import contextlib
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from werkzeug.security import generate_password_hash


def extract_csrf(html_bytes: bytes) -> str:
    m = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert m, "CSRF token not found in HTML"
    return m.group(1).decode("utf-8")


def extract_session_cookie(client, cookie_name: str = "cloudvault_session") -> str:
    cookie = client.get_cookie(cookie_name)
    assert cookie is not None, f"Cookie {cookie_name} not found"
    return cookie.value


def run_phase4_tests():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "session_v2.db"
        uploads_dir = tmp_path / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)

        os.environ.pop("S3_BUCKET", None)
        os.environ.pop("CLOUDVAULT_ENV", None)
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

        import app as app_module
        import config as config_module
        import storage
        from auth import limiter
        from models import AuditLog, User, UserSession, db

        flask_app = app_module.app
        storage.root = uploads_dir
        flask_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_file.as_posix()}"

        with flask_app.app_context():
            db.create_all()
            u1 = User(username="sess_user", email="sess@example.com", role="student", department="IT")
            u1.set_password("SessionPass123!")
            u2 = User(username="lock_user", email="lock@example.com", role="student", department="CSE")
            u2.set_password("LockPass123!")
            db.session.add_all([u1, u2])
            db.session.commit()

        try:
            # 1. Persistent SECRET_KEY enforcement in deployed mode
            orig_secret = os.environ.pop("SECRET_KEY", None)
            try:
                for bad_val in [None, "short-secret", "x" * 32]:
                    if bad_val is None:
                        os.environ.pop("SECRET_KEY", None)
                    else:
                        os.environ["SECRET_KEY"] = bad_val
                    try:
                        config_module.resolve_secret_key(is_deployed=True)
                        raise AssertionError("Expected RuntimeError for missing/weak deployed SECRET_KEY")
                    except RuntimeError:
                        pass

                strong_secret = "K9mP2vL8nQ4xR7wZ5cT3jB6hY1fD0sA!"
                os.environ["SECRET_KEY"] = strong_secret
                val, is_ephemeral = config_module.resolve_secret_key(is_deployed=True)
                assert val == strong_secret and is_ephemeral is False
            finally:
                if orig_secret is not None:
                    os.environ["SECRET_KEY"] = orig_secret
                else:
                    os.environ.pop("SECRET_KEY", None)
            print("[PASS] Persistent strong SECRET_KEY requirement in deployed mode verified")

            # 2. Old cookie replay after logout
            limiter.reset()
            c_replay = flask_app.test_client()
            l_csrf = extract_csrf(c_replay.get("/login").data)
            assert (
                c_replay.post(
                    "/login",
                    data={"csrf_token": l_csrf, "username": "sess_user", "password": "SessionPass123!"},
                ).status_code
                == 302
            )
            captured_cookie = extract_session_cookie(c_replay)
            dash_resp = c_replay.get("/")
            assert dash_resp.status_code == 200
            dash_csrf = extract_csrf(dash_resp.data)

            # Verify security headers & no-store caching on authenticated and auth pages
            for check_resp in [dash_resp, c_replay.get("/login"), c_replay.get("/register")]:
                assert check_resp.headers.get("X-Content-Type-Options") == "nosniff"
                assert check_resp.headers.get("X-Frame-Options") == "DENY"
                assert check_resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
                assert "Content-Security-Policy" in check_resp.headers
                assert "no-store" in check_resp.headers.get("Cache-Control", "")
                assert check_resp.headers.get("Pragma") == "no-cache"

            # Static CSS remains accessible with security headers
            css_resp = c_replay.get("/static/style.css")
            assert css_resp.status_code == 200
            assert css_resp.headers.get("X-Content-Type-Options") == "nosniff"

            # Logout and replay captured pre-logout cookie in a brand new client
            assert c_replay.post("/logout", data={"csrf_token": dash_csrf}).status_code == 302
            replay_client = flask_app.test_client()
            replay_client.set_cookie("cloudvault_session", captured_cookie)
            replayed_get = replay_client.get("/")
            assert replayed_get.status_code == 302
            assert "/login" in replayed_get.headers["Location"]
            print("[PASS] Security/cache headers verified and old cookie replay after logout rejected")

            # 3. Tampered session cookie rejection
            tampered = captured_cookie[:-2] + ("AA" if not captured_cookie.endswith("AA") else "BB")
            tamper_client = flask_app.test_client()
            tamper_client.set_cookie("cloudvault_session", tampered)
            tamp_resp = tamper_client.get("/")
            assert tamp_resp.status_code == 302
            assert "/login" in tamp_resp.headers["Location"]
            print("[PASS] Tampered session cookie rejected")

            # 4. Idle & Absolute session expiration
            limiter.reset()
            c_exp = flask_app.test_client()
            l_csrf = extract_csrf(c_exp.get("/login").data)
            assert (
                c_exp.post(
                    "/login",
                    data={"csrf_token": l_csrf, "username": "sess_user", "password": "SessionPass123!"},
                ).status_code
                == 302
            )
            assert c_exp.get("/").status_code == 200

            # Idle timeout expiration
            with c_exp.session_transaction() as sess:
                sess["_auth_last_seen"] = int(time.time()) - (
                    flask_app.config["SESSION_IDLE_TIMEOUT_SECONDS"] + 10
                )
            idle_resp = c_exp.get("/")
            assert idle_resp.status_code == 302
            assert "/login" in idle_resp.headers["Location"]

            # Absolute timeout expiration
            limiter.reset()
            l_csrf = extract_csrf(c_exp.get("/login").data)
            assert (
                c_exp.post(
                    "/login",
                    data={"csrf_token": l_csrf, "username": "sess_user", "password": "SessionPass123!"},
                ).status_code
                == 302
            )
            with c_exp.session_transaction() as sess:
                sess["_auth_issued_at"] = int(time.time()) - (
                    flask_app.config["SESSION_ABSOLUTE_TIMEOUT_SECONDS"] + 10
                )
            abs_resp = c_exp.get("/")
            assert abs_resp.status_code == 302
            assert "/login" in abs_resp.headers["Location"]
            print("[PASS] Idle and absolute session timeouts enforced")

            # 5. Account suspension & password change during active session
            limiter.reset()
            c_pw = flask_app.test_client()
            l_csrf = extract_csrf(c_pw.get("/login").data)
            assert (
                c_pw.post(
                    "/login",
                    data={"csrf_token": l_csrf, "username": "sess_user", "password": "SessionPass123!"},
                ).status_code
                == 302
            )
            assert c_pw.get("/").status_code == 200

            # Password change revokes active session immediately
            with flask_app.app_context():
                usr = User.query.filter_by(username="sess_user").first()
                usr.set_password("RotatedPass456!")
                db.session.commit()
            pw_revoked = c_pw.get("/")
            assert pw_revoked.status_code == 302
            assert "/login" in pw_revoked.headers["Location"]

            # Re-login with new password, then suspend account mid-session
            limiter.reset()
            l_csrf = extract_csrf(c_pw.get("/login").data)
            assert (
                c_pw.post(
                    "/login",
                    data={"csrf_token": l_csrf, "username": "sess_user", "password": "RotatedPass456!"},
                ).status_code
                == 302
            )
            assert c_pw.get("/").status_code == 200

            with flask_app.app_context():
                usr = User.query.filter_by(username="sess_user").first()
                usr.suspend()
                db.session.commit()

            susp_resp = c_pw.get("/")
            assert susp_resp.status_code == 302
            assert "/login" in susp_resp.headers["Location"]
            print("[PASS] Password rotation and mid-session account suspension revoke active cookies")

            # 6. Secure cookie flags & HSTS over simulated HTTPS
            orig_secure = flask_app.config["SESSION_COOKIE_SECURE"]
            flask_app.config["SESSION_COOKIE_SECURE"] = True
            flask_app.config["REMEMBER_COOKIE_SECURE"] = True
            try:
                limiter.reset()
                https_client = flask_app.test_client()
                l_get = https_client.get("/login", base_url="https://localhost")
                l_csrf = extract_csrf(l_get.data)
                # Strict HTTPS CSRF rejects missing Referer
                no_ref = https_client.post(
                    "/login",
                    base_url="https://localhost",
                    data={"csrf_token": l_csrf, "username": "lock_user", "password": "LockPass123!"},
                )
                assert no_ref.status_code == 403

                https_login = https_client.post(
                    "/login",
                    base_url="https://localhost",
                    headers={"Referer": "https://localhost/login"},
                    data={"csrf_token": l_csrf, "username": "lock_user", "password": "LockPass123!"},
                )
                assert https_login.status_code == 302
                set_cookies = https_login.headers.getlist("Set-Cookie")
                assert any(
                    "Secure" in ck and "HttpOnly" in ck and "SameSite=Lax" in ck
                    for ck in set_cookies
                ), f"Expected Secure+HttpOnly+SameSite=Lax cookie, got {set_cookies}"
                assert "max-age=31536000" in https_login.headers.get("Strict-Transport-Security", "")
            finally:
                flask_app.config["SESSION_COOKIE_SECURE"] = orig_secure
                flask_app.config["REMEMBER_COOKIE_SECURE"] = orig_secure
            print("[PASS] Secure, HttpOnly, SameSite=Lax cookies and HSTS verified over simulated HTTPS")

            # 7. Host header & forwarded IP spoofing prevention
            bad_host = flask_app.test_client().get("/login", headers={"Host": "evil.attacker.com"})
            assert bad_host.status_code == 400

            # With TRUST_PROXY_HEADERS=False, X-Forwarded-For is ignored
            flask_app.config["TRUST_PROXY_HEADERS"] = False
            with flask_app.test_request_context(
                "/login",
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
                headers={"X-Forwarded-For": "203.0.113.77"},
            ):
                from flask import request as flask_req

                assert flask_req.remote_addr == "127.0.0.1"

            # Verify TrustedProxyMiddleware directly via WSGI environ
            captured_addr = {}

            def probe_app(environ, start_response):
                captured_addr["remote"] = environ.get("REMOTE_ADDR")
                captured_addr["xff"] = environ.get("HTTP_X_FORWARDED_FOR")
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [b"ok"]

            mw = app_module.TrustedProxyMiddleware(probe_app, flask_app)

            def call_mw(remote_ip, xff):
                env = {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/",
                    "SERVER_NAME": "127.0.0.1",
                    "SERVER_PORT": "5000",
                    "wsgi.url_scheme": "http",
                    "REMOTE_ADDR": remote_ip,
                    "HTTP_X_FORWARDED_FOR": xff,
                }
                mw(env, lambda _s, _h: None)

            flask_app.config["TRUST_PROXY_HEADERS"] = True
            flask_app.config["TRUSTED_PROXY_IPS"] = {"127.0.0.1", "::1"}
            try:
                # Untrusted proxy IP cannot spoof X-Forwarded-For
                call_mw("198.51.100.10", "203.0.113.99")
                assert captured_addr["remote"] == "198.51.100.10"
                assert captured_addr["xff"] is None

                # Trusted Ngrok proxy (127.0.0.1) uses rightmost 1 hop, ignoring spoofed left IP
                call_mw("127.0.0.1", "9.9.9.9, 203.0.113.55")
                assert captured_addr["remote"] == "203.0.113.55"
            finally:
                flask_app.config["TRUST_PROXY_HEADERS"] = False
            print("[PASS] Untrusted Host header and spoofed X-Forwarded-For headers blocked")

            # 8. Persistent SQLite account lockout surviving limiter resets
            limiter.reset()
            c_lock = flask_app.test_client()
            l_csrf = extract_csrf(c_lock.get("/login").data)
            for _ in range(5):
                r = c_lock.post(
                    "/login",
                    data={"csrf_token": l_csrf, "username": "lock_user", "password": "WrongPassword!"},
                )
                assert r.status_code == 401

            # Simulate process/memory rate-limiter reset -> SQLite lockout still blocks valid password
            limiter.reset()
            locked_resp = c_lock.post(
                "/login",
                data={"csrf_token": l_csrf, "username": "lock_user", "password": "LockPass123!"},
            )
            assert locked_resp.status_code == 401
            assert b"Invalid username/email or password." in locked_resp.data

            with flask_app.app_context():
                lu = User.query.filter_by(username="lock_user").first()
                assert lu.is_locked() is True
                assert AuditLog.query.filter_by(user_id=lu.id, action="ACCOUNT_LOCKED").count() >= 1
            print("[PASS] Persistent SQLite account lockout enforced across rate-limiter resets")

            # 9. Safe schema migration from pre-Phase-4 SQLite database (fresh process with legacy DB URI)
            legacy_db = tmp_path / "legacy_v3.db"
            mig_backup_dir = tmp_path / "mig_backups"

            with contextlib.closing(sqlite3.connect(legacy_db)) as conn:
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
                        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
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
                legacy_hash = generate_password_hash("LegacyPass123!")
                conn.execute(
                    "INSERT INTO users (id, username, email, password_hash, role, department) VALUES (1, 'legacy_admin', 'legacy@example.com', ?, 'admin', 'IT')",
                    (legacy_hash,),
                )
                conn.execute(
                    "INSERT INTO files (user_id, storage_key, original_filename, department, semester, extension, size_bytes, storage_backend) VALUES (1, 'notes/IT/Sem1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_note.txt', 'note.txt', 'IT', 'Sem1', '.txt', 42, 'local')"
                )
                conn.execute(
                    "INSERT INTO audit_logs (user_id, action, detail) VALUES (1, 'ADMIN_CREATED', 'Pre-Phase-4 admin')"
                )
                conn.commit()

            mig_env = os.environ.copy()
            mig_env.pop("S3_BUCKET", None)
            mig_env["DATABASE_URL"] = f"sqlite:///{legacy_db.as_posix()}"

            mig_res1 = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app", "migrate-db", "--backup-dir", str(mig_backup_dir)],
                env=mig_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert mig_res1.returncode == 0, mig_res1.stdout + mig_res1.stderr
            assert len(list(mig_backup_dir.glob("pre_migrate_*.db"))) == 1

            # Second run is idempotent
            mig_res2 = subprocess.run(
                [sys.executable, "-m", "flask", "--app", "app", "migrate-db", "--backup-dir", str(mig_backup_dir)],
                env=mig_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert mig_res2.returncode == 0, mig_res2.stdout + mig_res2.stderr
            assert "already up to date" in mig_res2.stdout

            # Verify migrated legacy_admin can authenticate and legacy rows remain intact
            verify_code = (
                "import re, app\n"
                "from models import AuditLog, FileRecord, User, UserSession, db\n"
                "c = app.app.test_client()\n"
                "tok = re.search(rb'name=\"csrf_token\"\\s+value=\"([^\"]+)\"', c.get('/login').data).group(1).decode()\n"
                "r = c.post('/login', data={'csrf_token': tok, 'username': 'legacy_admin', 'password': 'LegacyPass123!'})\n"
                "assert r.status_code == 302, r.status_code\n"
                "assert c.get('/').status_code == 200\n"
                "with app.app.app_context():\n"
                "    la = User.query.filter_by(username='legacy_admin').first()\n"
                "    assert la is not None and la.session_version == 1 and la.failed_login_count == 0\n"
                "    assert FileRecord.query.filter_by(user_id=la.id).count() == 1\n"
                "    assert AuditLog.query.filter_by(user_id=la.id, action='ADMIN_CREATED').count() == 1\n"
                "    assert UserSession.query.filter_by(user_id=la.id).count() == 1\n"
                "    db.session.remove(); db.engine.dispose()\n"
            )
            mig_verify = subprocess.run(
                [sys.executable, "-c", verify_code],
                env=mig_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert mig_verify.returncode == 0, mig_verify.stdout + mig_verify.stderr
            print("[PASS] Safe pre-Phase-4 SQLite schema migration + backup + idempotency verified")
        finally:
            with flask_app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    run_phase4_tests()
    print("Session V2 security tests passed")
