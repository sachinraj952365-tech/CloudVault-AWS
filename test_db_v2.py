import contextlib
import importlib
import os
import sqlite3
import tempfile
from pathlib import Path

from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError


def expect_integrity_error(db_session, fn, label):
    try:
        fn()
        db_session.commit()
    except IntegrityError:
        db_session.rollback()
        return
    raise AssertionError(f"Expected IntegrityError for {label}, but commit succeeded")


def run_tests():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "db" / "test_cloudvault.db"
        backup_dir = tmp_path / "backups"

        # Configure temporary DB before importing config/app
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
        os.environ["CLOUDVAULT_BACKUP_DIR"] = str(backup_dir)
        os.environ.pop("S3_BUCKET", None)

        import config as config_module
        import app as app_module
        from models import AuditLog, FileRecord, User, db

        flask_app = app_module.app
        flask_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_file.as_posix()}"
        flask_app.config["BACKUP_DIR"] = backup_dir

        # 0. Session cookie & security configuration verification
        assert flask_app.config["SESSION_COOKIE_HTTPONLY"] is True
        assert flask_app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
        assert flask_app.config["SESSION_COOKIE_SECURE"] is False
        assert flask_app.config["REMEMBER_COOKIE_HTTPONLY"] is True
        assert flask_app.config["REMEMBER_COOKIE_SAMESITE"] == "Lax"
        assert flask_app.config["MAX_CONTENT_LENGTH"] == 5 * 1024 * 1024
        assert flask_app.config["TRUSTED_HOSTS"] == ["127.0.0.1", "localhost"]
        assert len(str(flask_app.config["SECRET_KEY"])) >= 64

        os.environ["SESSION_COOKIE_SECURE"] = "true"
        importlib.reload(config_module)
        assert config_module.Config.SESSION_COOKIE_SECURE is True
        assert config_module.Config.REMEMBER_COOKIE_SECURE is True
        os.environ.pop("SESSION_COOKIE_SECURE", None)
        importlib.reload(config_module)
        print("[PASS] Session cookie security configuration verified (HttpOnly, SameSite=Lax, HTTPS toggle)")

        runner = flask_app.test_cli_runner()

        # 1. Test `flask init-db`
        res_init = runner.invoke(args=["init-db"])
        assert res_init.exit_code == 0, res_init.output
        assert db_file.exists(), "SQLite file was not created by init-db"

        with flask_app.app_context():
            inspector = inspect(db.engine)
            tables = set(inspector.get_table_names())
            assert {"users", "files", "audit_logs"}.issubset(tables), f"Missing tables: {tables}"

            fk_on = db.session.execute(text("PRAGMA foreign_keys")).scalar()
            journal = db.session.execute(text("PRAGMA journal_mode")).scalar()
            assert fk_on == 1, f"Expected foreign_keys=1, got {fk_on}"
            assert str(journal).lower() == "wal", f"Expected WAL mode, got {journal}"
        print("[PASS] Database initialization (init-db) created schema with SQLite foreign_keys + WAL mode")

        # 2. Test `flask create-admin`
        res_admin = runner.invoke(
            args=[
                "create-admin",
                "--username",
                "admin_test",
                "--email",
                "Admin@Example.com",
                "--password",
                "StrongPass123!",
            ]
        )
        assert res_admin.exit_code == 0, res_admin.output

        res_dup = runner.invoke(
            args=[
                "create-admin",
                "--username",
                "admin_test",
                "--email",
                "other@example.com",
                "--password",
                "StrongPass123!",
            ]
        )
        assert res_dup.exit_code != 0

        res_bad_email = runner.invoke(
            args=[
                "create-admin",
                "--username",
                "admin_bad_email",
                "--email",
                "not-an-email",
                "--password",
                "StrongPass123!",
            ]
        )
        assert res_bad_email.exit_code != 0

        with flask_app.app_context():
            admin = User.query.filter_by(username="admin_test").first()
            assert admin is not None
            assert admin.email == "admin@example.com"
            assert admin.role == "admin"
            assert admin.password_hash != "StrongPass123!"
            assert admin.check_password("StrongPass123!") is True
            assert admin.check_password("WrongPass") is False
            assert AuditLog.query.filter_by(user_id=admin.id, action="ADMIN_CREATED").count() == 1
        print("[PASS] Secure admin creation hashed password, recorded AuditLog, and rejected invalid/duplicate inputs")

        # 3. Test User unique, password, and role constraints
        with flask_app.app_context():
            u1 = User(username="student1", email="s1@example.com", role="student", department="IT")
            u1.set_password("StudentPass1!")
            db.session.add(u1)
            db.session.commit()

            u2 = User(username="student2", email="s2@example.com", role="student", department="CSE")
            u2.set_password("StudentPass2!")
            db.session.add(u2)
            db.session.commit()

            # Verify password hashing & verification
            assert u1.password_hash != "StudentPass1!"
            assert u1.check_password("StudentPass1!") is True
            assert u1.check_password("studentpass1!") is False

            # Short password rejected
            try:
                bad_pw = User(username="shortpw", email="sp@example.com")
                bad_pw.set_password("1234567")
                raise AssertionError("Expected ValueError for short password")
            except ValueError:
                pass

            # Duplicate username
            def dup_username():
                db.session.add(User(username="student1", email="unique1@example.com", password_hash="x"))

            expect_integrity_error(db.session, dup_username, "duplicate username")

            # Duplicate email
            def dup_email():
                db.session.add(User(username="unique_u", email="s1@example.com", password_hash="x"))

            expect_integrity_error(db.session, dup_email, "duplicate email")

            # Invalid role constraint ('student' and 'admin' allowed only)
            def bad_role():
                db.session.add(User(username="badrole", email="br@example.com", password_hash="x", role="superadmin"))

            expect_integrity_error(db.session, bad_role, "invalid role")

            def empty_role():
                db.session.add(User(username="emptyrole", email="er@example.com", password_hash="x", role=""))

            expect_integrity_error(db.session, empty_role, "empty role")

            # Non-positive quota
            def bad_quota():
                db.session.add(User(username="badquota", email="bq@example.com", password_hash="x", storage_quota_bytes=0))

            expect_integrity_error(db.session, bad_quota, "non-positive quota")

            # Username < 3 chars
            def short_user():
                db.session.add(User(username="ab", email="su@example.com", password_hash="x"))

            expect_integrity_error(db.session, short_user, "short username")
        print("[PASS] Unique username/email, password hashing, and student/admin role constraints verified")

        # 4. Test FileRecord constraints & quota isolation
        with flask_app.app_context():
            u1 = User.query.filter_by(username="student1").first()
            u2 = User.query.filter_by(username="student2").first()

            f1 = FileRecord(
                user_id=u1.id,
                storage_key=f"notes/users/{u1.id}/IT/Sem5/{'a'*32}_notes.pdf",
                original_filename="notes.pdf",
                department="IT",
                semester="Sem5",
                extension=".pdf",
                size_bytes=1024,
                storage_backend="local",
            )
            f2 = FileRecord(
                user_id=u2.id,
                storage_key=f"notes/users/{u2.id}/CSE/Sem3/{'b'*32}_lab.txt",
                original_filename="lab.txt",
                department="CSE",
                semester="Sem3",
                extension=".txt",
                size_bytes=2048,
                storage_backend="s3",
            )
            db.session.add_all([f1, f2])
            db.session.commit()

            assert u1.used_bytes() == 1024
            assert u2.used_bytes() == 2048
            assert u1.remaining_quota_bytes() == u1.storage_quota_bytes - 1024

            def dup_key():
                db.session.add(
                    FileRecord(
                        user_id=u2.id,
                        storage_key=f1.storage_key,
                        original_filename="notes.pdf",
                        department="IT",
                        semester="Sem5",
                        extension=".pdf",
                        size_bytes=50,
                        storage_backend="local",
                    )
                )

            expect_integrity_error(db.session, dup_key, "duplicate storage_key")

            def bad_dept():
                db.session.add(
                    FileRecord(
                        user_id=u1.id,
                        storage_key="notes/users/1/BIO/Sem1/k_a.txt",
                        original_filename="a.txt",
                        department="BIO",
                        semester="Sem1",
                        extension=".txt",
                        size_bytes=10,
                        storage_backend="local",
                    )
                )

            expect_integrity_error(db.session, bad_dept, "invalid department")

            def bad_sem():
                db.session.add(
                    FileRecord(
                        user_id=u1.id,
                        storage_key="notes/users/1/IT/Sem9/k_a.txt",
                        original_filename="a.txt",
                        department="IT",
                        semester="Sem9",
                        extension=".txt",
                        size_bytes=10,
                        storage_backend="local",
                    )
                )

            expect_integrity_error(db.session, bad_sem, "invalid semester")

            def bad_backend():
                db.session.add(
                    FileRecord(
                        user_id=u1.id,
                        storage_key="notes/users/1/IT/Sem1/k_b.txt",
                        original_filename="b.txt",
                        department="IT",
                        semester="Sem1",
                        extension=".txt",
                        size_bytes=10,
                        storage_backend="gcs",
                    )
                )

            expect_integrity_error(db.session, bad_backend, "invalid storage_backend")

            def neg_size():
                db.session.add(
                    FileRecord(
                        user_id=u1.id,
                        storage_key="notes/users/1/IT/Sem1/k_c.txt",
                        original_filename="c.txt",
                        department="IT",
                        semester="Sem1",
                        extension=".txt",
                        size_bytes=-1,
                        storage_backend="local",
                    )
                )

            expect_integrity_error(db.session, neg_size, "negative size_bytes")

            def bad_fk():
                db.session.add(
                    FileRecord(
                        user_id=99999,
                        storage_key="notes/users/99999/IT/Sem1/k_d.txt",
                        original_filename="d.txt",
                        department="IT",
                        semester="Sem1",
                        extension=".txt",
                        size_bytes=10,
                        storage_backend="local",
                    )
                )

            expect_integrity_error(db.session, bad_fk, "nonexistent user_id FK")
        print("[PASS] FileRecord constraints, FK enforcement, and per-user quota sums verified")

        # 5. Test `flask backup-db` and `flask restore-db` round-trip recovery
        res_bk = runner.invoke(args=["backup-db", "--dest", str(backup_dir)])
        assert res_bk.exit_code == 0, res_bk.output
        backups = list(backup_dir.glob("cloudvault_*.db"))
        assert len(backups) == 1
        backup_file = backups[0]

        with contextlib.closing(sqlite3.connect(backup_file)) as conn:
            ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
            assert ic == "ok", f"Backup integrity_check failed: {ic}"

        # Simulate destructive data loss (delete student2 and cascade their file)
        with flask_app.app_context():
            u2 = User.query.filter_by(username="student2").first()
            assert u2 is not None
            db.session.delete(u2)
            db.session.commit()
            assert User.query.filter_by(username="student2").first() is None
            assert FileRecord.query.count() == 1

        # Restore from backup and verify student2 and their FileRecord returned
        res_restore = runner.invoke(args=["restore-db", "--source", str(backup_file)])
        assert res_restore.exit_code == 0, res_restore.output

        with flask_app.app_context():
            restored_u2 = User.query.filter_by(username="student2").first()
            assert restored_u2 is not None
            assert restored_u2.check_password("StudentPass2!") is True
            assert FileRecord.query.filter_by(user_id=restored_u2.id).count() == 1
            assert User.query.count() == 3
        print("[PASS] Database backup and restoration round-trip verified")

        # 6. Test Flask-Login user_loader and cascade/audit behavior
        with flask_app.app_context():
            u1 = User.query.filter_by(username="student1").first()
            loaded = app_module.load_user(str(u1.id))
            assert loaded is not None and loaded.username == "student1"
            assert loaded.is_active is True

            db.session.add(AuditLog(user_id=u1.id, action="UPLOAD", target_key="notes/users/x"))
            db.session.commit()

            u1_id = u1.id
            db.session.delete(u1)
            db.session.commit()

            assert FileRecord.query.filter_by(user_id=u1_id).count() == 0
            retained_log = AuditLog.query.filter_by(action="UPLOAD").first()
            assert retained_log is not None and retained_log.user_id is None
        print("[PASS] Flask-Login user_loader, ON DELETE CASCADE, and AuditLog SET NULL verified")

        # Release SQLAlchemy engine handles before TemporaryDirectory cleanup on Windows
        with flask_app.app_context():
            db.session.remove()
            db.engine.dispose()


if __name__ == "__main__":
    run_tests()
    print("Database V2 tests passed")
