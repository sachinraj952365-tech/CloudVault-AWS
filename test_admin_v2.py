import contextlib
import io
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch


def extract_csrf(html_bytes: bytes) -> str:
    m = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert m, "CSRF token not found in HTML"
    return m.group(1).decode("utf-8")


def login_client(flask_app, limiter, username: str, password: str):
    limiter.reset()
    client = flask_app.test_client()
    tok = extract_csrf(client.get("/login").data)
    r = client.post("/login", data={"csrf_token": tok, "username": username, "password": password})
    assert r.status_code == 302
    dash = client.get("/")
    assert dash.status_code == 200
    return client, extract_csrf(dash.data)


def run_admin_tests():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "admin_v2.db"
        uploads_dir = tmp_path / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)

        os.environ.pop("S3_BUCKET", None)
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

        import app as app_module
        import storage
        from auth import limiter
        from models import AuditLog, FileRecord, UploadReservation, User, db

        flask_app = app_module.app
        storage.root = uploads_dir
        storage.bucket = None
        flask_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_file.as_posix()}"
        flask_app.config["UPLOAD_RATE_LIMIT"] = "200 per minute"
        flask_app.config["AUTH_RATE_LIMIT"] = "200 per minute"

        with flask_app.app_context():
            db.create_all()
            adm1 = User(username="adm_one", email="adm1@example.com", role="admin", department="IT")
            adm1.set_password("AdminOnePass1!")
            stu1 = User(
                username="stu_one",
                email="stu1@example.com",
                role="student",
                department="CSE",
                storage_quota_bytes=2000,
            )
            stu1.set_password("StudentOne1!")
            db.session.add_all([adm1, stu1])
            db.session.commit()
            adm1_id, stu1_id = adm1.id, stu1.id

        try:
            # 1. Anonymous & Student access rejected on every admin endpoint + CSRF enforcement
            anon = flask_app.test_client()
            assert anon.get("/admin/").status_code == 302
            assert anon.post("/admin/users/1/toggle-status").status_code == 403
            assert anon.post("/admin/users/1/role").status_code == 403
            assert anon.post("/admin/users/1/quota").status_code == 403
            assert anon.post("/admin/reservations/abc/recover").status_code == 403

            stu_cli, stu_csrf = login_client(flask_app, limiter, "stu_one", "StudentOne1!")
            assert b"/admin" not in stu_cli.get("/").data  # Admin console link hidden from students
            assert stu_cli.get("/admin/").status_code == 403
            assert stu_cli.post(f"/admin/users/{adm1_id}/toggle-status", data={"csrf_token": stu_csrf}).status_code == 403
            assert stu_cli.post(f"/admin/users/{stu1_id}/role", data={"csrf_token": stu_csrf, "role": "admin"}).status_code == 403
            assert stu_cli.post(f"/admin/users/{stu1_id}/quota", data={"csrf_token": stu_csrf, "quota_bytes": "50000"}).status_code == 403
            assert stu_cli.post("/admin/reservations/abc/recover", data={"csrf_token": stu_csrf}).status_code == 403

            # Student uploads private file; admin CANNOT download or delete private student file
            assert (
                stu_cli.post(
                    "/upload",
                    data={
                        "csrf_token": stu_csrf,
                        "department": "CSE",
                        "semester": "3",
                        "file": (io.BytesIO(b"private student data"), "stu_private.txt"),
                    },
                ).status_code
                == 302
            )
            with flask_app.app_context():
                stu_file = FileRecord.query.filter_by(user_id=stu1_id).first()
                assert stu_file is not None
                stu_file_id = stu_file.id

            adm_cli, adm_csrf = login_client(flask_app, limiter, "adm_one", "AdminOnePass1!")
            assert b"/admin" in adm_cli.get("/").data
            assert adm_cli.get(f"/download/{stu_file_id}").status_code == 403
            assert adm_cli.post(f"/delete/{stu_file_id}", data={"csrf_token": adm_csrf}).status_code == 403

            # Missing CSRF on every admin mutation returns 403
            assert adm_cli.post(f"/admin/users/{stu1_id}/toggle-status").status_code == 403
            assert adm_cli.post(f"/admin/users/{stu1_id}/role", data={"role": "admin"}).status_code == 403
            assert adm_cli.post(f"/admin/users/{stu1_id}/quota", data={"quota_bytes": "5000"}).status_code == 403
            assert adm_cli.post("/admin/reservations/missing/recover").status_code == 403
            assert adm_cli.post("/reauth", data={"password": "AdminOnePass1!"}).status_code == 403
            print("[PASS] Anonymous/student blocks, student file privacy, and admin CSRF checks verified")

            # 2. Recent reauthentication requirement on sensitive admin actions
            with adm_cli.session_transaction() as sess:
                sess["_reauth_at"] = int(time.time()) - (flask_app.config["ADMIN_REAUTH_WINDOW_SECONDS"] + 30)

            adm_get_stale = adm_cli.get("/admin/")
            assert adm_get_stale.status_code == 200
            assert b"Reauthentication Required for Mutations" in adm_get_stale.data
            adm_csrf = extract_csrf(adm_get_stale.data)

            assert adm_cli.post(f"/admin/users/{stu1_id}/toggle-status", data={"csrf_token": adm_csrf}).status_code == 403
            assert adm_cli.post(f"/admin/users/{stu1_id}/role", data={"csrf_token": adm_csrf, "role": "admin"}).status_code == 403
            assert adm_cli.post(f"/admin/users/{stu1_id}/quota", data={"csrf_token": adm_csrf, "quota_bytes": "5000"}).status_code == 403

            # Wrong reauth password rejected 401; correct password restores elevated window
            reauth_page = adm_cli.get("/reauth?next=/admin/")
            assert reauth_page.status_code == 200
            r_csrf = extract_csrf(reauth_page.data)
            assert adm_cli.post("/reauth", data={"csrf_token": r_csrf, "next": "/admin/", "password": "Wrong!"}).status_code == 401
            reauth_ok = adm_cli.post("/reauth", data={"csrf_token": r_csrf, "next": "/admin/", "password": "AdminOnePass1!"})
            assert reauth_ok.status_code == 302 and reauth_ok.headers["Location"].endswith("/admin/")
            adm_csrf = extract_csrf(adm_cli.get("/admin/").data)
            print("[PASS] Admin reauthentication enforcement and /reauth flow verified")

            # 3. Account suspension, reactivation, immediate session revocation & self-suspension guard
            assert stu_cli.get("/").status_code == 200
            assert adm_cli.post(f"/admin/users/{adm1_id}/toggle-status", data={"csrf_token": adm_csrf}).status_code == 400

            susp_resp = adm_cli.post(f"/admin/users/{stu1_id}/toggle-status", data={"csrf_token": adm_csrf})
            assert susp_resp.status_code == 302
            assert stu_cli.get("/").status_code == 302  # Immediate session revocation!

            react_resp = adm_cli.post(f"/admin/users/{stu1_id}/toggle-status", data={"csrf_token": adm_csrf})
            assert react_resp.status_code == 302
            stu_cli, stu_csrf = login_client(flask_app, limiter, "stu_one", "StudentOne1!")
            print("[PASS] Account suspension/reactivation and immediate session revocation verified")

            # 4. Last active admin protection (single & concurrent race)
            assert adm_cli.post(f"/admin/users/{adm1_id}/role", data={"csrf_token": adm_csrf, "role": "student"}).status_code == 409

            # Add second admin via role promotion and race concurrent demote/suspend on both admins
            assert adm_cli.post(f"/admin/users/{stu1_id}/role", data={"csrf_token": adm_csrf, "role": "admin"}).status_code == 302
            adm2_cli, adm2_csrf = login_client(flask_app, limiter, "stu_one", "StudentOne1!")

            # Refresh adm1_cli CSRF after role/session checks
            adm_csrf = extract_csrf(adm_cli.get("/admin/").data)
            race_barrier = threading.Barrier(4)

            def race_admin_mut(idx: int):
                race_barrier.wait(timeout=5)
                if idx == 0:
                    return adm_cli.post(f"/admin/users/{stu1_id}/role", data={"csrf_token": adm_csrf, "role": "student"}).status_code
                if idx == 1:
                    return adm2_cli.post(f"/admin/users/{adm1_id}/role", data={"csrf_token": adm2_csrf, "role": "student"}).status_code
                if idx == 2:
                    return adm_cli.post(f"/admin/users/{stu1_id}/toggle-status", data={"csrf_token": adm_csrf}).status_code
                return adm2_cli.post(f"/admin/users/{adm1_id}/toggle-status", data={"csrf_token": adm2_csrf}).status_code

            with ThreadPoolExecutor(max_workers=4) as pool:
                race_codes = list(pool.map(race_admin_mut, range(4)))
            assert all(c in (302, 403, 409) for c in race_codes), f"Unexpected race codes: {race_codes}"

            with flask_app.app_context():
                active_admins = User.query.filter_by(role="admin", is_active=True).count()
                assert active_admins >= 1, f"Zero active admins left after race! codes={race_codes}"
                # Restore clean state: adm_one = active admin, stu_one = active student
                a1 = db.session.get(User, adm1_id)
                s1 = db.session.get(User, stu1_id)
                a1.role = "admin"
                a1.is_active = True
                s1.role = "student"
                s1.is_active = True
                db.session.commit()
            print(f"[PASS] Last active admin invariant preserved under concurrent race (active_admins={active_admins})")

            # 5. Atomic quota updates (never below used+reserved) & concurrent upload+quota checks
            adm_cli, adm_csrf = login_client(flask_app, limiter, "adm_one", "AdminOnePass1!")
            stu_cli, stu_csrf = login_client(flask_app, limiter, "stu_one", "StudentOne1!")
            # stu_one currently has 20B file -> reducing quota to 10B must fail 409
            assert adm_cli.post(f"/admin/users/{stu1_id}/quota", data={"csrf_token": adm_csrf, "quota_bytes": "10"}).status_code == 409
            assert adm_cli.post(f"/admin/users/{stu1_id}/quota", data={"csrf_token": adm_csrf, "quota_bytes": "500"}).status_code == 302

            # Concurrent quota updates & uploads
            q_clients = [login_client(flask_app, limiter, "stu_one", "StudentOne1!") for _ in range(4)]
            a_clients = [login_client(flask_app, limiter, "adm_one", "AdminOnePass1!") for _ in range(4)]
            q_barrier = threading.Barrier(8)

            def run_q_race(i):
                q_barrier.wait(timeout=5)
                if i < 4:
                    c, t = q_clients[i]
                    return c.post(
                        "/upload",
                        data={"csrf_token": t, "department": "CSE", "semester": "1", "file": (io.BytesIO(b"Q" * 100), f"qr_{i}.txt")},
                    ).status_code
                c, t = a_clients[i - 4]
                return c.post(
                    f"/admin/users/{stu1_id}/quota",
                    data={"csrf_token": t, "quota_bytes": str(250 + (i - 4) * 50)},
                ).status_code

            with ThreadPoolExecutor(max_workers=8) as pool:
                q_codes = list(pool.map(run_q_race, range(8)))
            assert all(c in (302, 409, 413) for c in q_codes)
            with flask_app.app_context():
                s1 = db.session.get(User, stu1_id)
                assert s1.used_bytes() + s1.reserved_bytes() <= s1.storage_quota_bytes
            print("[PASS] Atomic quota updates and concurrent upload/quota invariants verified")

            # 6. Guarded, idempotent reservation recovery & ambiguous storage failure
            with flask_app.app_context():
                now = datetime.now(timezone.utc)
                r_active = UploadReservation(
                    id="res-active",
                    user_id=stu1_id,
                    storage_key=f"notes/users/{stu1_id}/CSE/Sem1/{'a'*32}_active.txt",
                    original_filename="active.txt",
                    department="CSE",
                    semester="Sem1",
                    extension=".txt",
                    size_bytes=50,
                    storage_backend="local",
                    status="RESERVED",
                    expires_at=now + timedelta(minutes=5),
                )
                r_inflight = UploadReservation(
                    id="res-inflight",
                    user_id=stu1_id,
                    storage_key=f"notes/users/{stu1_id}/CSE/Sem1/{'b'*32}_inflight.txt",
                    original_filename="inflight.txt",
                    department="CSE",
                    semester="Sem1",
                    extension=".txt",
                    size_bytes=50,
                    storage_backend="local",
                    status="RESERVED",
                    expires_at=now - timedelta(minutes=5),
                )
                r_stale = UploadReservation(
                    id="res-stale",
                    user_id=stu1_id,
                    storage_key=f"notes/users/{stu1_id}/CSE/Sem1/{'c'*32}_stale.txt",
                    original_filename="stale.txt",
                    department="CSE",
                    semester="Sem1",
                    extension=".txt",
                    size_bytes=75,
                    storage_backend="local",
                    status="RESERVED",
                    expires_at=now - timedelta(minutes=5),
                )
                db.session.add_all([r_active, r_inflight, r_stale])
                db.session.commit()

            # Write orphan file matching r_stale so cleanup actually removes it
            storage.write_reserved_user_bytes(
                f"notes/users/{stu1_id}/CSE/Sem1/{'c'*32}_stale.txt", b"stale payload", stu1_id
            )
            # Also create an unmatched orphan object to verify read-only reconciliation preserves it
            unmatched_orphan = storage.upload_user_bytes(stu1_id, "CSE", "1", "keep_orphan.txt", b"orphan")

            adm_cli, adm_csrf = login_client(flask_app, limiter, "adm_one", "AdminOnePass1!")
            # Active lease rejected 409
            assert adm_cli.post("/admin/reservations/res-active/recover", data={"csrf_token": adm_csrf}).status_code == 409
            # In-flight upload rejected 409 even though lease expired
            with storage.track_active_upload("res-inflight"):
                assert adm_cli.post("/admin/reservations/res-inflight/recover", data={"csrf_token": adm_csrf}).status_code == 409

            # Ambiguous storage failure keeps CLEANUP_PENDING (502) and does not release quota
            with patch.object(storage, "verify_absent_or_delete_user_file", return_value=False):
                assert adm_cli.post("/admin/reservations/res-stale/recover", data={"csrf_token": adm_csrf}).status_code == 502
            with flask_app.app_context():
                assert db.session.get(UploadReservation, "res-stale").status == "CLEANUP_PENDING"

            # Confirmed cleanup releases reservation, and repeat/concurrent recovery is idempotent
            rec_1 = adm_cli.post("/admin/reservations/res-stale/recover", data={"csrf_token": adm_csrf})
            rec_2 = adm_cli.post("/admin/reservations/res-stale/recover", data={"csrf_token": adm_csrf})
            assert rec_1.status_code == 302 and rec_2.status_code == 302
            with flask_app.app_context():
                assert db.session.get(UploadReservation, "res-stale").status == "RELEASED"
                assert AuditLog.query.filter_by(action="RESERVATION_RECOVERED", target_label="res-stale").count() == 1
            assert (uploads_dir / unmatched_orphan).is_file()  # Read-only orphan untouched
            print("[PASS] Guarded, idempotent reservation recovery and ambiguous failure protection verified")

            # 7. Pagination, filters, XSS escaping & secret-free AuditLogs
            with flask_app.app_context():
                for i in range(12):
                    u = User(
                        username=f"stu_page_{i}",
                        email=f"sp{i}@example.com",
                        role="student",
                        department="ECE",
                    )
                    u.set_password("PageUser123!")
                    db.session.add(u)
                db.session.add(
                    AuditLog(
                        user_id=adm1_id,
                        actor_username="<script>alert('xss')</script>",
                        action="XSS_CHECK",
                        target_label="<img src=x onerror=alert(1)>",
                        result="info",
                        detail="<b>escaped</b>",
                    )
                )
                db.session.commit()

            p1 = adm_cli.get("/admin/?user_page=1&audit_page=1")
            p2 = adm_cli.get("/admin/?user_page=2&audit_page=2")
            assert p1.status_code == 200 and p2.status_code == 200
            assert b"stu_page_0" in p1.data
            assert b"stu_page_11" in p2.data
            assert b"<script>alert('xss')</script>" not in p1.data
            assert b"&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in p1.data
            assert b"<img src=x onerror=alert(1)>" not in p1.data
            assert b"AdminOnePass1!" not in p1.data
            assert b"StudentOne1!" not in p1.data
            # Search & filter query
            filtered_u = adm_cli.get("/admin/?user_q=stu_page_11&user_role=student&user_status=active")
            assert b"stu_page_11" in filtered_u.data and b"stu_page_0" not in filtered_u.data
            print("[PASS] User/Audit pagination, search/filters, XSS escaping, and secret-free logs verified")

            # 8. Phase 6 -> Phase 7 additive SQLite migration & backup/restore
            p6_db = tmp_path / "legacy_p6.db"
            p6_bk = tmp_path / "p6_mig_backups"
            with contextlib.closing(sqlite3.connect(p6_db)) as conn:
                conn.executescript(
                    """
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY,
                        username VARCHAR(64) NOT NULL UNIQUE,
                        email VARCHAR(120) NOT NULL UNIQUE,
                        password_hash VARCHAR(255) NOT NULL,
                        role VARCHAR(16) NOT NULL DEFAULT 'student',
                        department VARCHAR(16) NOT NULL DEFAULT 'Other',
                        storage_quota_bytes INTEGER NOT NULL DEFAULT 52428800,
                        is_active BOOLEAN NOT NULL DEFAULT 1,
                        session_version INTEGER NOT NULL DEFAULT 1,
                        failed_login_count INTEGER NOT NULL DEFAULT 0,
                        locked_until DATETIME,
                        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE user_sessions (
                        id VARCHAR(64) PRIMARY KEY,
                        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        session_version INTEGER NOT NULL,
                        issued_at DATETIME NOT NULL,
                        last_seen_at DATETIME NOT NULL,
                        expires_at DATETIME NOT NULL,
                        revoked BOOLEAN NOT NULL DEFAULT 0,
                        revoked_at DATETIME
                    );
                    CREATE TABLE files (
                        id INTEGER PRIMARY KEY,
                        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        storage_key VARCHAR(512) NOT NULL UNIQUE,
                        original_filename VARCHAR(120) NOT NULL,
                        department VARCHAR(16) NOT NULL,
                        semester VARCHAR(8) NOT NULL,
                        extension VARCHAR(10) NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        storage_backend VARCHAR(16) NOT NULL,
                        is_deleting BOOLEAN NOT NULL DEFAULT 0,
                        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE upload_reservations (
                        id VARCHAR(36) PRIMARY KEY,
                        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        storage_key VARCHAR(512) NOT NULL UNIQUE,
                        original_filename VARCHAR(120) NOT NULL,
                        department VARCHAR(16) NOT NULL,
                        semester VARCHAR(8) NOT NULL,
                        extension VARCHAR(10) NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        storage_backend VARCHAR(16) NOT NULL,
                        status VARCHAR(24) NOT NULL DEFAULT 'RESERVED',
                        error_detail VARCHAR(255),
                        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        expires_at DATETIME NOT NULL,
                        finalized_at DATETIME,
                        released_at DATETIME
                    );
                    CREATE TABLE audit_logs (
                        id INTEGER PRIMARY KEY,
                        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                        action VARCHAR(32) NOT NULL,
                        target_key VARCHAR(512),
                        detail VARCHAR(255),
                        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    """
                )
                conn.commit()
            mig_env = os.environ.copy()
            mig_env.pop("S3_BUCKET", None)
            mig_env["DATABASE_URL"] = f"sqlite:///{p6_db.as_posix()}"
            m1 = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app", "migrate-db", "--backup-dir", str(p6_bk)],
                env=mig_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert m1.returncode == 0, m1.stdout + m1.stderr
            assert "audit_logs.actor_username" in m1.stdout and "audit_logs.result" in m1.stdout
            m2 = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app", "migrate-db", "--backup-dir", str(p6_bk)],
                env=mig_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert m2.returncode == 0 and "already up to date" in m2.stdout

            # Phase 7 backup-db & restore-db
            p7_bk_dir = tmp_path / "p7_backups"
            runner = flask_app.test_cli_runner()
            bk_r = runner.invoke(args=["backup-db", "--dest", str(p7_bk_dir)])
            assert bk_r.exit_code == 0, bk_r.output
            bk_file = list(p7_bk_dir.glob("cloudvault_*.db"))[0]
            with flask_app.app_context():
                pre_logs = AuditLog.query.count()
                AuditLog.query.delete()
                db.session.commit()
                assert AuditLog.query.count() == 0
            rst_r = runner.invoke(args=["restore-db", "--source", str(bk_file)])
            assert rst_r.exit_code == 0, rst_r.output
            with flask_app.app_context():
                assert AuditLog.query.count() == pre_logs
            print("[PASS] Phase 6 -> Phase 7 migration and Phase 7 backup/restore verified")
        finally:
            with flask_app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    run_admin_tests()
    print("Admin V2 tests passed")
