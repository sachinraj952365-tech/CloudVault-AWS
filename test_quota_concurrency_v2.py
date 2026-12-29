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


def new_authed_client(flask_app, limiter, username: str, password: str):
    limiter.reset()
    client = flask_app.test_client()
    tok = extract_csrf(client.get("/login").data)
    r = client.post("/login", data={"csrf_token": tok, "username": username, "password": password})
    assert r.status_code == 302
    dash = client.get("/")
    assert dash.status_code == 200
    return client, extract_csrf(dash.data)


def run_phase6_tests():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "phase6_concurrency.db"
        uploads_dir = tmp_path / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)

        os.environ.pop("S3_BUCKET", None)
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

        import app as app_module
        import storage
        from auth import limiter
        from models import AuditLog, FileRecord, UploadReservation, User, db, run_atomic_sqlite_tx

        flask_app = app_module.app
        storage.root = uploads_dir
        storage.bucket = None
        flask_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_file.as_posix()}"
        flask_app.config["UPLOAD_RATE_LIMIT"] = "200 per minute"
        flask_app.config["MAX_FILES_PER_USER"] = 100
        flask_app.config["GLOBAL_MAX_STORAGE_BYTES"] = 50 * 1024 * 1024

        with flask_app.app_context():
            db.create_all()
            u_conc = User(
                username="conc_user",
                email="conc@example.com",
                role="student",
                department="IT",
                storage_quota_bytes=500,
            )
            u_conc.set_password("ConcPass123!")

            u_slow = User(
                username="slow_user",
                email="slow@example.com",
                role="student",
                department="CSE",
                storage_quota_bytes=500,
            )
            u_slow.set_password("SlowPass123!")

            u_other = User(
                username="other_user",
                email="other@example.com",
                role="student",
                department="ECE",
                storage_quota_bytes=5000,
            )
            u_other.set_password("OtherPass123!")

            db.session.add_all([u_conc, u_slow, u_other])
            db.session.commit()
            u_conc_id, u_slow_id, u_other_id = u_conc.id, u_slow.id, u_other.id

        try:
            # 1. Repeated multi-round 24-thread concurrent uploads near 500B user quota (5 rounds = 120 attempts)
            worker_clients = [
                new_authed_client(flask_app, limiter, "conc_user", "ConcPass123!")
                for _ in range(24)
            ]
            payload_100 = b"X" * 100
            round_results = []
            max_user_observed = 0

            for rnd in range(5):
                # Reset conc_user's committed files & reservations cleanly between stress rounds
                with flask_app.app_context():
                    for r in FileRecord.query.filter_by(user_id=u_conc_id).all():
                        storage.delete_user_file(r.storage_key, u_conc_id)
                        db.session.delete(r)
                    UploadReservation.query.filter_by(user_id=u_conc_id).delete()
                    db.session.commit()

                barrier = threading.Barrier(24)

                def do_concurrent_upload(idx: int):
                    cli, tok = worker_clients[idx]
                    barrier.wait(timeout=10)
                    r = cli.post(
                        "/upload",
                        data={
                            "csrf_token": tok,
                            "department": "IT",
                            "semester": "5",
                            "file": (io.BytesIO(payload_100), f"c_r{rnd}_{idx}.txt"),
                        },
                    )
                    return r.status_code

                with ThreadPoolExecutor(max_workers=24) as pool:
                    statuses = list(pool.map(do_concurrent_upload, range(24)))

                succeeded = statuses.count(302)
                rejected = statuses.count(413)
                assert succeeded == 5 and rejected == 19, f"Round {rnd}: expected 5x302 and 19x413, got {statuses}"
                round_results.append((succeeded, rejected))

                with flask_app.app_context():
                    uc = db.session.get(User, u_conc_id)
                    total_held = uc.used_bytes() + uc.reserved_bytes()
                    max_user_observed = max(max_user_observed, total_held)
                    assert uc.used_bytes() == 500
                    assert uc.reserved_bytes() == 0
                    assert uc.file_count() == 5
                    assert UploadReservation.query.filter_by(user_id=u_conc_id, status="FINALIZED").count() == 5
                    assert UploadReservation.query.filter_by(user_id=u_conc_id, status="RESERVED").count() == 0
            print(
                f"[PASS] 5x24 (120 total) concurrent uploads near 500B quota: "
                f"rounds={round_results}, max_user_storage={max_user_observed}/500B"
            )

            # 1b. 20 concurrent multi-user uploads competing against GLOBAL_MAX_STORAGE_BYTES (600B after clearing conc_user)
            with flask_app.app_context():
                for r in FileRecord.query.filter_by(user_id=u_conc_id).all():
                    storage.delete_user_file(r.storage_key, u_conc_id)
                    db.session.delete(r)
                UploadReservation.query.filter_by(user_id=u_conc_id).delete()
                db.session.commit()

            flask_app.config["GLOBAL_MAX_STORAGE_BYTES"] = 600
            multi_clients = [
                new_authed_client(
                    flask_app,
                    limiter,
                    "conc_user" if i < 10 else "other_user",
                    "ConcPass123!" if i < 10 else "OtherPass123!",
                )
                for i in range(20)
            ]
            g_barrier = threading.Barrier(20)

            def do_global_upload(idx: int):
                cli, tok = multi_clients[idx]
                g_barrier.wait(timeout=10)
                return cli.post(
                    "/upload",
                    data={
                        "csrf_token": tok,
                        "department": "IT" if idx < 10 else "ECE",
                        "semester": "5",
                        "file": (io.BytesIO(b"G" * 100), f"g_{idx}.txt"),
                    },
                ).status_code

            with ThreadPoolExecutor(max_workers=20) as pool:
                g_statuses = list(pool.map(do_global_upload, range(20)))

            g_ok = g_statuses.count(302)
            g_rej = g_statuses.count(507) + g_statuses.count(413)
            assert g_ok == 6 and g_rej == 14, f"Expected 6 global successes, got {g_statuses}"
            with flask_app.app_context():
                from sqlalchemy import func

                g_used = db.session.query(func.coalesce(func.sum(FileRecord.size_bytes), 0)).scalar() or 0
                assert g_used == 600
                # Clean up global race files before subsequent tests
                for r in FileRecord.query.all():
                    storage.delete_user_file(r.storage_key, r.user_id)
                    db.session.delete(r)
                UploadReservation.query.delete()
                db.session.commit()
            flask_app.config["GLOBAL_MAX_STORAGE_BYTES"] = 50 * 1024 * 1024
            print(f"[PASS] 20 multi-user concurrent uploads against 600B global cap: {g_ok} succeeded, {g_rej} rejected, global_used=600/600B")

            # 2. No DB write lock held during slow S3/storage upload + pending reservation visible in dashboard
            slow_entered = threading.Event()
            slow_release = threading.Event()
            orig_write = storage.write_reserved_user_bytes

            def slow_write(key, data, user_id=None):
                if user_id == u_slow_id and len(data) == 400:
                    slow_entered.set()
                    assert slow_release.wait(timeout=10), "Timed out waiting to release slow upload"
                return orig_write(key, data, user_id=user_id)

            cli_slow1, csrf_slow1 = new_authed_client(flask_app, limiter, "slow_user", "SlowPass123!")
            cli_slow2, csrf_slow2 = new_authed_client(flask_app, limiter, "slow_user", "SlowPass123!")
            cli_other, csrf_other = new_authed_client(flask_app, limiter, "other_user", "OtherPass123!")

            with patch.object(storage, "write_reserved_user_bytes", side_effect=slow_write):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    fut_slow = pool.submit(
                        lambda: cli_slow1.post(
                            "/upload",
                            data={
                                "csrf_token": csrf_slow1,
                                "department": "CSE",
                                "semester": "3",
                                "file": (io.BytesIO(b"A" * 400), "slow400.txt"),
                            },
                        ).status_code
                    )
                    assert slow_entered.wait(timeout=5)

                    # While Thread 1 is stuck inside slow storage I/O:
                    # (a) User's second 200B upload is rejected immediately (400 reserved + 200 > 500)
                    r_over = cli_slow2.post(
                        "/upload",
                        data={
                            "csrf_token": csrf_slow2,
                            "department": "CSE",
                            "semester": "3",
                            "file": (io.BytesIO(b"B" * 200), "over200.txt"),
                        },
                    )
                    assert r_over.status_code == 413

                    # (b) Dashboard displays used=0, reserved=400, available=100, quota=500
                    dash_slow = cli_slow2.get("/")
                    assert dash_slow.status_code == 200
                    assert b'id="sidebarStorageReserved" class="js-format-size" data-bytes="400"' in dash_slow.data
                    assert b'id="sidebarStorageAvailable" class="js-format-size" data-bytes="100"' in dash_slow.data

                    # (c) Another user can commit to SQLite without waiting on Thread 1's storage I/O
                    r_other = cli_other.post(
                        "/upload",
                        data={
                            "csrf_token": csrf_other,
                            "department": "ECE",
                            "semester": "1",
                            "file": (io.BytesIO(b"C" * 100), "other100.txt"),
                        },
                    )
                    assert r_other.status_code == 302

                    slow_release.set()
                    assert fut_slow.result(timeout=5) == 302
            print("[PASS] Pending reservations accounted in quota/UI and no DB write lock held during slow I/O")

            # 3. Duplicate concurrent deletion idempotency + simultaneous uploads & deletions
            with flask_app.app_context():
                slow_file = FileRecord.query.filter_by(user_id=u_slow_id).first()
                target_del_id = slow_file.id

            del_clients = [
                new_authed_client(flask_app, limiter, "slow_user", "SlowPass123!")
                for _ in range(4)
            ]
            del_barrier = threading.Barrier(4)
            del_calls = []
            orig_del = storage.delete_user_file

            def tracked_del(key, user_id=None):
                del_calls.append(key)
                time.sleep(0.05)
                return orig_del(key, user_id=user_id)

            with patch.object(storage, "delete_user_file", side_effect=tracked_del):
                def run_dup_del(i):
                    c_d, t_d = del_clients[i]
                    del_barrier.wait(timeout=5)
                    return c_d.post(f"/delete/{target_del_id}", data={"csrf_token": t_d}).status_code

                with ThreadPoolExecutor(max_workers=4) as pool:
                    del_statuses = list(pool.map(run_dup_del, range(4)))

            assert del_statuses == [302, 302, 302, 302]
            assert len(del_calls) == 1, f"Expected storage delete once, called {len(del_calls)} times"
            # Sequential duplicate delete stays idempotent
            assert del_clients[0][0].post(f"/delete/{target_del_id}", data={"csrf_token": del_clients[0][1]}).status_code == 302
            with flask_app.app_context():
                us = db.session.get(User, u_slow_id)
                assert us.used_bytes() == 0
                assert AuditLog.query.filter_by(user_id=u_slow_id, action="DELETE").count() == 1

            # Simultaneous uploads & deletions mix
            mix_clients = [
                new_authed_client(flask_app, limiter, "slow_user", "SlowPass123!")
                for _ in range(10)
            ]
            # Seed 2 files of 150B each (300B used out of 500B)
            for idx in range(2):
                assert (
                    mix_clients[0][0].post(
                        "/upload",
                        data={
                            "csrf_token": mix_clients[0][1],
                            "department": "CSE",
                            "semester": "2",
                            "file": (io.BytesIO(b"M" * 150), f"seed_{idx}.txt"),
                        },
                    ).status_code
                    == 302
                )
            with flask_app.app_context():
                seed_ids = [r.id for r in FileRecord.query.filter_by(user_id=u_slow_id).all()]

            mix_barrier = threading.Barrier(10)

            def run_mix(i):
                c_m, t_m = mix_clients[i]
                mix_barrier.wait(timeout=5)
                if i < 2:
                    return c_m.post(f"/delete/{seed_ids[i]}", data={"csrf_token": t_m}).status_code
                return c_m.post(
                    "/upload",
                    data={
                        "csrf_token": t_m,
                        "department": "CSE",
                        "semester": "4",
                        "file": (io.BytesIO(b"N" * 150), f"mix_{i}.txt"),
                    },
                ).status_code

            with ThreadPoolExecutor(max_workers=10) as pool:
                mix_statuses = list(pool.map(run_mix, range(10)))
            assert all(s in (302, 413) for s in mix_statuses)
            with flask_app.app_context():
                us = db.session.get(User, u_slow_id)
                assert us.used_bytes() + us.reserved_bytes() <= us.storage_quota_bytes
            print("[PASS] Concurrent duplicate deletions idempotent and simultaneous upload/delete quota preserved")

            # 4. Exactly-once finalization & ambiguous S3 failure -> CLEANUP_PENDING + dry-run reconciliation
            with flask_app.app_context():
                # Clear slow_user's existing files cleanly to test exact states
                for r in FileRecord.query.filter_by(user_id=u_slow_id).all():
                    storage.delete_user_file(r.storage_key, u_slow_id)
                    db.session.delete(r)
                db.session.commit()

                # Exactly-once finalization test
                res_tuple, err_r = app_module._reserve_upload_slot(u_slow_id, "CSE", "1", "once.txt", ".txt", 50)
                assert err_r is None
                res_id_once, key_once = res_tuple
                storage.write_reserved_user_bytes(key_once, b"O" * 50, user_id=u_slow_id)
                fid1 = app_module.finalize_upload_reservation(res_id_once, u_slow_id)
                fid2 = app_module.finalize_upload_reservation(res_id_once, u_slow_id)
                assert fid1 == fid2 and FileRecord.query.filter_by(storage_key=key_once).count() == 1

            # Ambiguous S3 failure: upload fails AND cleanup cannot confirm absence -> CLEANUP_PENDING
            cli_amb, csrf_amb = new_authed_client(flask_app, limiter, "slow_user", "SlowPass123!")
            with patch.object(storage, "write_reserved_user_bytes", side_effect=RuntimeError("Ambiguous S3 timeout")), patch.object(
                storage, "verify_absent_or_delete_user_file", return_value=False
            ):
                r_amb = cli_amb.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_amb,
                        "department": "CSE",
                        "semester": "1",
                        "file": (io.BytesIO(b"Z" * 120), "ambig.txt"),
                    },
                )
                assert r_amb.status_code == 502

            with flask_app.app_context():
                us = db.session.get(User, u_slow_id)
                assert us.reserved_bytes() == 120  # Still held conservatively!
                assert UploadReservation.query.filter_by(user_id=u_slow_id, status="CLEANUP_PENDING").count() == 1
                assert AuditLog.query.filter_by(user_id=u_slow_id, action="UPLOAD_CLEANUP_PENDING").count() == 1

                # Add a stale expired RESERVED row, an orphan file on disk, and a missing file record
                stale_res = UploadReservation(
                    id="stale-res-1",
                    user_id=u_slow_id,
                    storage_key=f"notes/users/{u_slow_id}/CSE/Sem1/{'c'*32}_stale.txt",
                    original_filename="stale.txt",
                    department="CSE",
                    semester="Sem1",
                    extension=".txt",
                    size_bytes=25,
                    storage_backend="local",
                    status="RESERVED",
                    expires_at=datetime.now(timezone.utc) - timedelta(minutes=10),
                )
                missing_rec = FileRecord(
                    user_id=u_other_id,
                    storage_key=f"notes/users/{u_other_id}/ECE/Sem1/{'d'*32}_missing.txt",
                    original_filename="missing.txt",
                    department="ECE",
                    semester="Sem1",
                    extension=".txt",
                    size_bytes=10,
                    storage_backend="local",
                )
                db.session.add_all([stale_res, missing_rec])
                db.session.commit()

            orphan_key = storage.upload_user_bytes(u_other_id, "ECE", "1", "orphan.txt", b"orphan")

            cli_runner = flask_app.test_cli_runner()
            rec_out = cli_runner.invoke(args=["reconcile-storage"])
            assert rec_out.exit_code == 0, rec_out.output
            assert "stale_reservations=2" in rec_out.output
            assert "orphan_objects=1" in rec_out.output
            assert "missing_objects=1" in rec_out.output
            # Dry-run never deletes or mutates anything
            assert (uploads_dir / orphan_key).is_file()
            with flask_app.app_context():
                assert db.session.get(UploadReservation, "stale-res-1") is not None
            print("[PASS] Exactly-once finalization, CLEANUP_PENDING holding quota, and dry-run reconcile verified")

            # 5. SQLite lock contention: bounded retry success AND bounded failure when lock persists
            from sqlalchemy.exc import OperationalError

            lock_acquired = threading.Event()

            def hold_lock_briefly(duration: float):
                conn = sqlite3.connect(db_file)
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    lock_acquired.set()
                    time.sleep(duration)
                    conn.commit()
                finally:
                    conn.close()

            releaser = threading.Thread(target=hold_lock_briefly, args=(0.2,))
            releaser.start()
            assert lock_acquired.wait(timeout=5)
            try:
                with flask_app.app_context():
                    def write_under_contention():
                        db.session.add(AuditLog(user_id=u_other_id, action="LOCK_RETRY_OK", detail="Recovered from lock"))
                        return True

                    assert run_atomic_sqlite_tx(write_under_contention, max_retries=8) is True
            finally:
                releaser.join(timeout=5)

            # Verify run_atomic_sqlite_tx raises OperationalError after exact max_retries=3 (strictly bounded)
            attempts_counter = {"n": 0}

            def always_locked():
                attempts_counter["n"] += 1
                raise OperationalError("BEGIN IMMEDIATE", {}, Exception("database is locked"))

            with flask_app.app_context():
                try:
                    run_atomic_sqlite_tx(always_locked, max_retries=3)
                    raise AssertionError("Expected OperationalError after bounded retries")
                except OperationalError:
                    assert attempts_counter["n"] == 3, f"Expected 3 attempts, got {attempts_counter['n']}"
            print("[PASS] SQLite write-lock contention handled and retries strictly bounded (max_retries=3)")

            # 6. Per-user file-count limit, global storage limit, and upload rate limit
            cli_lim, csrf_lim = new_authed_client(flask_app, limiter, "other_user", "OtherPass123!")
            flask_app.config["MAX_FILES_PER_USER"] = 2
            # other_user already has 1 committed + 1 missing FileRecord = 2 files -> next upload blocked!
            r_fc = cli_lim.post(
                "/upload",
                data={
                    "csrf_token": csrf_lim,
                    "department": "ECE",
                    "semester": "1",
                    "file": (io.BytesIO(b"over file count"), "fc.txt"),
                },
            )
            assert r_fc.status_code == 413

            flask_app.config["MAX_FILES_PER_USER"] = 100
            flask_app.config["GLOBAL_MAX_STORAGE_BYTES"] = 200  # Existing committed+reserved bytes exceed 200B
            r_glob = cli_lim.post(
                "/upload",
                data={
                    "csrf_token": csrf_lim,
                    "department": "ECE",
                    "semester": "1",
                    "file": (io.BytesIO(b"over global"), "glob.txt"),
                },
            )
            assert r_glob.status_code == 507

            flask_app.config["GLOBAL_MAX_STORAGE_BYTES"] = 50 * 1024 * 1024
            flask_app.config["UPLOAD_RATE_LIMIT"] = "2 per minute"
            limiter.reset()
            r_rl1 = cli_lim.post("/upload", data={"csrf_token": csrf_lim, "department": "ECE", "semester": "1", "file": (io.BytesIO(b"1"), "r1.txt")})
            r_rl2 = cli_lim.post("/upload", data={"csrf_token": csrf_lim, "department": "ECE", "semester": "1", "file": (io.BytesIO(b"2"), "r2.txt")})
            r_rl3 = cli_lim.post("/upload", data={"csrf_token": csrf_lim, "department": "ECE", "semester": "1", "file": (io.BytesIO(b"3"), "r3.txt")})
            assert r_rl1.status_code == 302 and r_rl2.status_code == 302 and r_rl3.status_code == 429
            print("[PASS] Per-user file-count limit, global storage cap, and upload rate limit enforced")

            # 7. Safe additive migration from Phase 5 SQLite DB to Phase 6 schema
            p5_db = tmp_path / "legacy_p5.db"
            p5_backup_dir = tmp_path / "p5_backups"
            with contextlib.closing(sqlite3.connect(p5_db)) as conn:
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
                        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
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
            mig_env["DATABASE_URL"] = f"sqlite:///{p5_db.as_posix()}"
            m1 = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app", "migrate-db", "--backup-dir", str(p5_backup_dir)],
                env=mig_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert m1.returncode == 0, m1.stdout + m1.stderr
            assert "files.is_deleting" in m1.stdout and "table:upload_reservations" in m1.stdout
            assert len(list(p5_backup_dir.glob("pre_migrate_*.db"))) == 1
            m2 = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app", "migrate-db", "--backup-dir", str(p5_backup_dir)],
                env=mig_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert m2.returncode == 0 and "already up to date" in m2.stdout

            # 8. Phase 6 backup-db + restore-db preserves UploadReservation & FileRecord
            p6_bk_dir = tmp_path / "p6_backups"
            bk_res = cli_runner.invoke(args=["backup-db", "--dest", str(p6_bk_dir)])
            assert bk_res.exit_code == 0, bk_res.output
            bk_files = list(p6_bk_dir.glob("cloudvault_*.db"))
            assert len(bk_files) == 1

            with flask_app.app_context():
                pre_res_count = UploadReservation.query.count()
                pre_file_count = FileRecord.query.count()
                UploadReservation.query.delete()
                FileRecord.query.delete()
                db.session.commit()
                assert UploadReservation.query.count() == 0 and FileRecord.query.count() == 0

            rst_res = cli_runner.invoke(args=["restore-db", "--source", str(bk_files[0])])
            assert rst_res.exit_code == 0, rst_res.output
            with flask_app.app_context():
                assert UploadReservation.query.count() == pre_res_count
                assert FileRecord.query.count() == pre_file_count
            print("[PASS] Phase 5 -> Phase 6 migration + Phase 6 backup/restore round-trip verified")
        finally:
            with flask_app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    run_phase6_tests()
    print("Quota & Concurrency V2 tests passed")
