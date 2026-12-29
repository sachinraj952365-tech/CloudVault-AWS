import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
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


def reauth_admin(client, csrf_token: str, password: str) -> str:
    resp = client.post(
        "/reauth",
        data={"csrf_token": csrf_token, "password": password, "next": "/admin/"},
    )
    assert resp.status_code == 302
    admin_page = client.get("/admin/")
    assert admin_page.status_code == 200
    return extract_csrf(admin_page.data)


def run_security_audit_tests():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "audit_v2.db"
        uploads_dir = tmp_path / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)

        os.environ.pop("S3_BUCKET", None)
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

        import admin as admin_module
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
        flask_app.config["ADMIN_RATE_LIMIT"] = "200 per minute"

        with flask_app.app_context():
            db.create_all()
            adm1 = User(username="audit_adm1", email="audit_adm1@example.com", role="admin", department="IT")
            adm1.set_password("AuditAdmin1!")
            adm2 = User(username="audit_adm2", email="audit_adm2@example.com", role="admin", department="IT")
            adm2.set_password("AuditAdmin2!")
            stu = User(
                username="audit_stu",
                email="audit_stu@example.com",
                role="student",
                department="CSE",
                storage_quota_bytes=4096,
            )
            stu.set_password("AuditStudent1!")
            db.session.add_all([adm1, adm2, stu])
            db.session.commit()
            adm1_id, adm2_id, stu_id = adm1.id, adm2.id, stu.id

        try:
            # 1. Production / S3 fail-closed startup configuration validation
            env_base = os.environ.copy()
            env_base.pop("S3_BUCKET", None)
            env_base.pop("AWS_REGION", None)
            env_base.pop("SECRET_KEY", None)

            for bad_env, desc in [
                ({**env_base, "CLOUDVAULT_ENV": "production"}, "missing SECRET_KEY"),
                ({**env_base, "CLOUDVAULT_ENV": "production", "SECRET_KEY": "too_short"}, "short SECRET_KEY"),
                ({**env_base, "CLOUDVAULT_ENV": "production", "SECRET_KEY": "a" * 40}, "low-entropy SECRET_KEY"),
                (
                    {**env_base, "S3_BUCKET": "dummy-audit-bucket", "SECRET_KEY": "S3cr3t!KeyWithHighEntropy#2026_XYZ"},
                    "S3_BUCKET without AWS_REGION",
                ),
            ]:
                proc = subprocess.run(
                    [sys.executable, "-c", "import config"],
                    cwd=str(Path(__file__).parent),
                    env=bad_env,
                    capture_output=True,
                    text=True,
                )
                assert proc.returncode != 0, f"Expected startup failure for {desc}"

            # 2. In-transaction admin re-verification blocks concurrent demotion/suspension races
            adm1_cli, adm1_csrf = login_client(flask_app, limiter, "audit_adm1", "AuditAdmin1!")
            adm1_csrf = reauth_admin(adm1_cli, adm1_csrf, "AuditAdmin1!")

            # Intercept run_atomic_sqlite_tx in admin_module to simulate Adm2 demoting Adm1 right before _tx()
            orig_atomic = admin_module.run_atomic_sqlite_tx

            def demote_adm1_then_run(fn, max_retries=10):
                conn = sqlite3.connect(str(db_file))
                try:
                    conn.execute("UPDATE users SET role = 'student' WHERE id = ?", (adm1_id,))
                    conn.commit()
                finally:
                    conn.close()
                return orig_atomic(fn, max_retries=max_retries)

            with patch.object(admin_module, "run_atomic_sqlite_tx", side_effect=demote_adm1_then_run):
                race_resp = adm1_cli.post(
                    f"/admin/users/{stu_id}/quota",
                    data={"csrf_token": adm1_csrf, "quota_bytes": "999999"},
                )
            assert race_resp.status_code == 403, f"Expected 403, got {race_resp.status_code}: {race_resp.data!r}"

            with flask_app.app_context():
                stu_after = db.session.get(User, stu_id)
                assert stu_after.storage_quota_bytes == 4096
                all_logs = [(l.id, l.user_id, l.action, l.result) for l in AuditLog.query.all()]
                denied_log = (
                    AuditLog.query.filter_by(user_id=adm1_id, action="ADMIN_ACCESS_DENIED", result="denied")
                    .order_by(AuditLog.id.desc())
                    .first()
                )
                assert denied_log is not None, f"Missing denied AuditLog; resp={race_resp.data!r}; logs={all_logs}"

            # Also verify concurrent suspension blocks recover_reservation inside _release_tx
            expired_key = storage.build_user_key(stu_id, "CSE", "1", "stale_race.txt")
            with flask_app.app_context():
                res_id = "race_res_001"
                db.session.add(
                    UploadReservation(
                        id=res_id,
                        user_id=stu_id,
                        storage_key=expired_key,
                        original_filename="stale_race.txt",
                        department="CSE",
                        semester="Sem1",
                        extension=".txt",
                        size_bytes=100,
                        storage_backend="local",
                        status="RESERVED",
                        expires_at=datetime.now(timezone.utc) - timedelta(seconds=60),
                    )
                )
                db.session.commit()

            adm2_cli, adm2_csrf = login_client(flask_app, limiter, "audit_adm2", "AuditAdmin2!")
            adm2_csrf = reauth_admin(adm2_cli, adm2_csrf, "AuditAdmin2!")

            def suspend_adm2_then_run(fn, max_retries=10):
                conn = sqlite3.connect(str(db_file))
                try:
                    conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (adm2_id,))
                    conn.commit()
                finally:
                    conn.close()
                return orig_atomic(fn, max_retries=max_retries)

            with patch.object(admin_module, "run_atomic_sqlite_tx", side_effect=suspend_adm2_then_run):
                rec_race = adm2_cli.post(
                    f"/admin/reservations/{res_id}/recover",
                    data={"csrf_token": adm2_csrf},
                )
            assert rec_race.status_code == 403, f"Expected 403, got {rec_race.status_code}: {rec_race.data!r}"

            with flask_app.app_context():
                rec_still_held = db.session.get(UploadReservation, res_id)
                assert rec_still_held.status == "RESERVED"
                # Restore adm1 and adm2 as active admins for remaining tests
                db.session.get(User, adm1_id).role = "admin"
                db.session.get(User, adm2_id).is_active = True
                db.session.commit()

            # 3. Legacy routes blocked for students + AuditLog ADMIN_ACCESS_DENIED recorded
            stu_cli, stu_csrf = login_client(flask_app, limiter, "audit_stu", "AuditStudent1!")
            assert stu_cli.get("/legacy/files").status_code == 403
            assert stu_cli.get("/legacy/download/notes/IT/Sem1/abc.txt").status_code == 403
            assert stu_cli.post("/legacy/delete/notes/IT/Sem1/abc.txt", data={"csrf_token": stu_csrf}).status_code == 403
            with flask_app.app_context():
                leg_denied = AuditLog.query.filter_by(
                    user_id=stu_id, action="ADMIN_ACCESS_DENIED", target_label="/legacy/files", result="denied"
                ).first()
                assert leg_denied is not None

            # 4. File validation: zero-byte, spoofed signatures, NUL-byte text, oversized, traversal
            bad_files = [
                ("empty.txt", b"", 400),
                ("fake.png", b"<?php system($_GET['c']); ?>", 400),
                ("fake.jpg", b"<html><script>alert(1)</script></html>", 400),
                ("fake.pdf", b"NOT_A_PDF_HEADER_12345", 400),
                ("binary.txt", b"hello\x00world", 400),
                ("huge.txt", b"A" * (5 * 1024 * 1024 + 1), 413),
            ]
            for fname, payload, expected_status in bad_files:
                r = stu_cli.post(
                    "/upload",
                    data={
                        "csrf_token": stu_csrf,
                        "department": "CSE",
                        "semester": "1",
                        "file": (io.BytesIO(payload), fname),
                    },
                    content_type="multipart/form-data",
                )
                assert r.status_code == expected_status, f"{fname} got {r.status_code} != {expected_status}"

            # Path traversal filename sanitized + XSS escaping check + AuditLog completeness
            r_xss = stu_cli.post(
                "/upload",
                data={
                    "csrf_token": stu_csrf,
                    "department": "CSE",
                    "semester": "1",
                    "file": (io.BytesIO(b"clean study text"), "../../<script>alert(1)</script>_notes.txt"),
                },
                content_type="multipart/form-data",
            )
            assert r_xss.status_code == 302
            dash_html = stu_cli.get("/")
            assert b"<script>alert(1)</script>" not in dash_html.data

            with flask_app.app_context():
                rec = FileRecord.query.filter_by(user_id=stu_id).first()
                assert rec is not None
                assert storage.user_pattern.fullmatch(rec.storage_key)
                rec_id = rec.id
                up_log = AuditLog.query.filter_by(user_id=stu_id, action="UPLOAD", result="success").first()
                assert up_log is not None and up_log.actor_username == "audit_stu" and up_log.target_label

            with stu_cli.get(f"/download/{rec_id}") as dl:
                assert dl.status_code == 200
                assert dl.data == b"clean study text"
                # Security headers verification
                assert dl.headers.get("X-Content-Type-Options") == "nosniff"
                assert dl.headers.get("X-Frame-Options") == "DENY"
                assert "Content-Security-Policy" in dl.headers
                assert "no-store" in (dl.headers.get("Cache-Control") or "")

            del_r = stu_cli.post(f"/delete/{rec_id}", data={"csrf_token": stu_csrf})
            assert del_r.status_code == 302

            # 5. In-flight upload reservation cannot be recovered even if expired
            adm1_cli, adm1_csrf = login_client(flask_app, limiter, "audit_adm1", "AuditAdmin1!")
            adm1_csrf = reauth_admin(adm1_cli, adm1_csrf, "AuditAdmin1!")
            with storage.track_active_upload(res_id):
                inf_r = adm1_cli.post(
                    f"/admin/reservations/{res_id}/recover",
                    data={"csrf_token": adm1_csrf},
                )
                assert inf_r.status_code == 409

            # 6. Admin reconciliation rate limiting
            flask_app.config["ADMIN_RATE_LIMIT"] = "3 per minute"
            limiter.reset()
            for _ in range(3):
                assert adm1_cli.get("/admin/").status_code == 200
            assert adm1_cli.get("/admin/").status_code == 429

            # 7. CLI reconcile-storage read-only verification
            cli_env = os.environ.copy()
            cli_env.pop("S3_BUCKET", None)
            cli_env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
            rec_cli = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app.py", "reconcile-storage"],
                cwd=str(Path(__file__).parent),
                env=cli_env,
                capture_output=True,
                text=True,
            )
            assert rec_cli.returncode == 0, f"reconcile-storage failed: {rec_cli.stderr}"
            assert "[DRY-RUN RECONCILE]" in rec_cli.stdout
            assert f"id={res_id}" in rec_cli.stdout
            assert "No objects or database records were modified." in rec_cli.stdout
            with flask_app.app_context():
                still_held = db.session.get(UploadReservation, res_id)
                assert still_held is not None and still_held.status == "RESERVED"

            # 8. Cryptographically secure random (CSPRNG) production secret key generation
            import config as config_module

            k1 = config_module.generate_secret_key()
            k2 = config_module.generate_secret_key()
            assert k1 != k2 and len(k1) == 64 and re.fullmatch(r"[0-9a-f]{64}", k1)
            old_secret = os.environ.get("SECRET_KEY")
            try:
                os.environ["SECRET_KEY"] = k1
                resolved_k, ephem = config_module.resolve_secret_key(is_deployed=True)
                assert resolved_k == k1 and ephem is False
            finally:
                if old_secret is None:
                    os.environ.pop("SECRET_KEY", None)
                else:
                    os.environ["SECRET_KEY"] = old_secret

            sec_cli = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app.py", "generate-secret"],
                cwd=str(Path(__file__).parent),
                env=cli_env,
                capture_output=True,
                text=True,
            )
            assert sec_cli.returncode == 0
            assert re.fullmatch(r"[0-9a-f]{64}", sec_cli.stdout.strip())

            # 9. Expired lease, concurrent recovery race, finalize/recover conflict & service restart
            flask_app.config["ADMIN_RATE_LIMIT"] = "200 per minute"
            limiter.reset()
            crash_key = storage.build_user_key(stu_id, "CSE", "1", "crash_orphan.txt")
            unexp_key = storage.build_user_key(stu_id, "CSE", "1", "unexpired.txt")
            storage.write_reserved_user_bytes(crash_key, b"C" * 2048, user_id=stu_id)
            with flask_app.app_context():
                db.session.add_all(
                    [
                        UploadReservation(
                            id="res_crash_orphan",
                            user_id=stu_id,
                            storage_key=crash_key,
                            original_filename="crash_orphan.txt",
                            department="CSE",
                            semester="Sem1",
                            extension=".txt",
                            size_bytes=2048,
                            storage_backend="local",
                            status="RESERVED",
                            expires_at=datetime.now(timezone.utc) - timedelta(seconds=120),
                        ),
                        UploadReservation(
                            id="res_unexpired",
                            user_id=stu_id,
                            storage_key=unexp_key,
                            original_filename="unexpired.txt",
                            department="CSE",
                            semester="Sem1",
                            extension=".txt",
                            size_bytes=512,
                            storage_backend="local",
                            status="RESERVED",
                            expires_at=datetime.now(timezone.utc) + timedelta(seconds=180),
                        ),
                    ]
                )
                db.session.commit()

            # Simulate worker/service restart by clearing in-memory active upload tracking
            storage.ACTIVE_RESERVATION_IDS.clear()

            # Active/unexpired lease cannot be recovered even after restart (409)
            unexp_resp = adm1_cli.post(
                "/admin/reservations/res_unexpired/recover",
                data={"csrf_token": adm1_csrf},
            )
            assert unexp_resp.status_code == 409

            # Concurrent 4-thread duplicate recovery race on expired crash orphan
            def _race_recover(_idx):
                return adm1_cli.post(
                    "/admin/reservations/res_crash_orphan/recover",
                    data={"csrf_token": adm1_csrf},
                ).status_code

            with ThreadPoolExecutor(max_workers=4) as pool:
                rec_codes = list(pool.map(_race_recover, range(4)))
            assert all(c == 302 for c in rec_codes), f"Unexpected recovery race codes: {rec_codes}"

            with flask_app.app_context():
                orphan_rec = db.session.get(UploadReservation, "res_crash_orphan")
                assert orphan_rec is not None and orphan_rec.status == "RELEASED"
                # Storage object on disk must be removed and AuditLog recorded exactly once
                assert not (uploads_dir / f"user_{stu_id}").exists() or not any(
                    p.name == Path(crash_key).name for p in uploads_dir.rglob("*")
                )
                rec_logs = AuditLog.query.filter_by(
                    action="RESERVATION_RECOVERED", target_label="res_crash_orphan"
                ).count()
                assert rec_logs == 1, f"Expected exactly 1 recovery log, got {rec_logs}"
                # Late finalization of an already-released reservation must fail safely
                try:
                    app_module.finalize_upload_reservation("res_crash_orphan", stu_id)
                    raise AssertionError("Expected RuntimeError finalizing RELEASED reservation")
                except RuntimeError:
                    pass

            # Real subprocess restart verification: fresh Python process shares same SQLite + uploads dir
            restart_script = """
import os, pathlib, re, io
os.environ.pop("S3_BUCKET", None)
os.environ["DATABASE_URL"] = os.environ["TEST_DB_URL"]
import app as app_module, storage
from auth import limiter
from models import UploadReservation, db
storage.root = pathlib.Path(os.environ["TEST_UPLOADS"])
storage.bucket = None
flask_app = app_module.app
flask_app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["TEST_DB_URL"]
limiter.reset()
adm = flask_app.test_client()
t_log = re.search(rb'name="csrf_token"\\s+value="([^"]+)"', adm.get("/login").data).group(1).decode()
assert adm.post("/login", data={"csrf_token": t_log, "username": "audit_adm1", "password": "AuditAdmin1!"}).status_code == 302
t_adm = re.search(rb'name="csrf_token"\\s+value="([^"]+)"', adm.get("/admin/").data).group(1).decode()
# Recover leftover expired res_id across fresh restart
assert adm.post("/admin/reservations/race_res_001/recover", data={"csrf_token": t_adm}).status_code == 302
# Student still has 512B held by unexpired lease on 4096B quota -> 3600B fails (413), 3584B succeeds (302)
stu = flask_app.test_client()
t_slog = re.search(rb'name="csrf_token"\\s+value="([^"]+)"', stu.get("/login").data).group(1).decode()
assert stu.post("/login", data={"csrf_token": t_slog, "username": "audit_stu", "password": "AuditStudent1!"}).status_code == 302
t_sdash = re.search(rb'name="csrf_token"\\s+value="([^"]+)"', stu.get("/").data).group(1).decode()
r_over = stu.post("/upload", data={"csrf_token": t_sdash, "department": "CSE", "semester": "1", "file": (io.BytesIO(b"A" * 3600), "too_big_after_restart.txt")}, content_type="multipart/form-data")
assert r_over.status_code == 413, f"Expected 413, got {r_over.status_code}"
r_ok = stu.post("/upload", data={"csrf_token": t_sdash, "department": "CSE", "semester": "1", "file": (io.BytesIO(b"A" * 3584), "fits_exact.txt")}, content_type="multipart/form-data")
assert r_ok.status_code == 302, f"Expected 302, got {r_ok.status_code}"
with flask_app.app_context():
    assert db.session.get(UploadReservation, "race_res_001").status == "RELEASED"
    db.session.remove()
    db.engine.dispose()
print("RESTART_SUBPROCESS_OK")
"""
            restart_env = os.environ.copy()
            restart_env.pop("S3_BUCKET", None)
            restart_env["TEST_DB_URL"] = f"sqlite:///{db_file.as_posix()}"
            restart_env["TEST_UPLOADS"] = str(uploads_dir)
            rs_proc = subprocess.run(
                [sys.executable, "-c", restart_script],
                cwd=str(Path(__file__).parent),
                env=restart_env,
                capture_output=True,
                text=True,
            )
            assert rs_proc.returncode == 0, f"Restart test failed: {rs_proc.stderr}\n{rs_proc.stdout}"
            assert "RESTART_SUBPROCESS_OK" in rs_proc.stdout

        finally:
            limiter.reset()
            with flask_app.app_context():
                db.session.remove()
                db.engine.dispose()

    print("PHASE 8 SECURITY AUDIT PASSED (ALL CHECKS GREEN)")


if __name__ == "__main__":
    run_security_audit_tests()
