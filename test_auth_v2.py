import io
import os
import re
import tempfile
from pathlib import Path


def extract_csrf(html_bytes: bytes) -> str:
    m = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert m, "CSRF token not found in HTML"
    return m.group(1).decode("utf-8")


def run_security_tests():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "auth_v2.db"
        uploads_dir = tmp_path / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)

        os.environ.pop("S3_BUCKET", None)
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

        import app as app_module
        import storage
        from auth import limiter
        from models import AuditLog, User, db

        flask_app = app_module.app
        storage.root = uploads_dir
        flask_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_file.as_posix()}"
        flask_app.config["REGISTRATION_ENABLED"] = True
        flask_app.config["REGISTRATION_INVITE_CODE"] = ""

        with flask_app.app_context():
            db.create_all()
            admin = User(username="sec_admin", email="secadmin@example.com", role="admin", department="IT")
            admin.set_password("AdminSecret123!")
            db.session.add(admin)
            db.session.commit()

        try:
            _execute_security_suite(flask_app, storage, limiter, AuditLog, User, db)
        finally:
            with flask_app.app_context():
                db.session.remove()
                db.engine.dispose()


def _execute_security_suite(flask_app, storage, limiter, AuditLog, User, db):
        # 1. Unauthenticated access rejection
        anon = flask_app.test_client()
        assert anon.get("/").status_code == 302
        assert "/login" in anon.get("/").headers["Location"]
        assert anon.get("/download/1").status_code == 302
        assert anon.get("/legacy/download/notes/IT/Sem1/" + ("a" * 32) + "_x.txt").status_code == 302
        assert anon.post("/upload").status_code == 403
        assert anon.post("/delete/1").status_code == 403
        assert anon.post("/legacy/delete/notes/IT/Sem1/" + ("a" * 32) + "_x.txt").status_code == 403
        assert anon.get("/logout").status_code == 405
        assert anon.post("/logout").status_code == 403
        print("[PASS] Unauthenticated access and GET /logout rejected")

        # 2. Successful & unsuccessful registration + privilege escalation prevention + duplicate rejection
        c1 = flask_app.test_client()
        reg_get = c1.get("/register")
        assert reg_get.status_code == 200
        reg_csrf = extract_csrf(reg_get.data)

        # Invalid fields
        bad_pw = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_a",
                "email": "student_a@example.com",
                "department": "IT",
                "password": "short",
                "confirm_password": "short",
            },
        )
        assert bad_pw.status_code == 400

        bad_dept = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_a",
                "email": "student_a@example.com",
                "department": "BIO",
                "password": "StudentPass123!",
                "confirm_password": "StudentPass123!",
            },
        )
        assert bad_dept.status_code == 400

        # Valid registration attempting role escalation -> must remain 'student'
        ok_reg = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_a",
                "email": "Student_A@Example.com",
                "department": "CSE",
                "password": "StudentPass123!",
                "confirm_password": "StudentPass123!",
                "role": "admin",
                "storage_quota_bytes": "999999999",
            },
        )
        assert ok_reg.status_code == 302
        assert "/login" in ok_reg.headers["Location"]

        with flask_app.app_context():
            sa = User.query.filter_by(username="student_a").first()
            assert sa is not None
            assert sa.role == "student"
            assert sa.email == "student_a@example.com"
            assert sa.password_hash != "StudentPass123!"
            assert sa.check_password("StudentPass123!") is True
            assert sa.storage_quota_bytes == flask_app.config["DEFAULT_USER_QUOTA_BYTES"]
            assert AuditLog.query.filter_by(user_id=sa.id, action="REGISTER").count() == 1

        # Duplicate username / email rejected
        dup_u = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_a",
                "email": "other@example.com",
                "department": "IT",
                "password": "StudentPass123!",
                "confirm_password": "StudentPass123!",
            },
        )
        assert dup_u.status_code == 409

        dup_e = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_b",
                "email": "STUDENT_A@example.com",
                "department": "IT",
                "password": "StudentPass123!",
                "confirm_password": "StudentPass123!",
            },
        )
        assert dup_e.status_code == 409
        print("[PASS] Registration validation, password hashing, duplicate rejection, and privilege escalation prevention verified")

        # 3. Controlled registration (invite code & toggle)
        limiter.reset()
        flask_app.config["REGISTRATION_INVITE_CODE"] = "GROUP-INVITE-2026"
        bad_inv = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_inv",
                "email": "inv@example.com",
                "department": "ECE",
                "password": "StudentPass123!",
                "confirm_password": "StudentPass123!",
                "invite_code": "WRONG-CODE",
            },
        )
        assert bad_inv.status_code == 403

        ok_inv = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_inv",
                "email": "inv@example.com",
                "department": "ECE",
                "password": "StudentPass123!",
                "confirm_password": "StudentPass123!",
                "invite_code": "GROUP-INVITE-2026",
            },
        )
        assert ok_inv.status_code == 302

        flask_app.config["REGISTRATION_ENABLED"] = False
        reg_disabled = c1.post(
            "/register",
            data={
                "csrf_token": reg_csrf,
                "username": "student_closed",
                "email": "closed@example.com",
                "department": "IT",
                "password": "StudentPass123!",
                "confirm_password": "StudentPass123!",
            },
        )
        assert reg_disabled.status_code == 403
        flask_app.config["REGISTRATION_ENABLED"] = True
        flask_app.config["REGISTRATION_INVITE_CODE"] = ""
        print("[PASS] Controlled registration (invite code & config toggle) verified")

        # 4. Generic login errors, inactive account rejection, cookie security & open redirect prevention
        limiter.reset()
        c2 = flask_app.test_client()
        l_get = c2.get("/login")
        l_csrf = extract_csrf(l_get.data)

        bad_user_resp = c2.post(
            "/login",
            data={"csrf_token": l_csrf, "username": "nonexistent_user", "password": "SomePassword1!"},
        )
        bad_pass_resp = c2.post(
            "/login",
            data={"csrf_token": l_csrf, "username": "student_a", "password": "WrongPassword1!"},
        )
        assert bad_user_resp.status_code == 401
        assert bad_pass_resp.status_code == 401
        assert b"Invalid username/email or password." in bad_user_resp.data
        assert b"Invalid username/email or password." in bad_pass_resp.data

        # Inactive account login rejected with same generic message
        with flask_app.app_context():
            u_inv = User.query.filter_by(username="student_inv").first()
            u_inv.is_active = False
            db.session.commit()

        inactive_resp = c2.post(
            "/login",
            data={"csrf_token": l_csrf, "username": "student_inv", "password": "StudentPass123!"},
        )
        assert inactive_resp.status_code == 401
        assert b"Invalid username/email or password." in inactive_resp.data

        # Open redirect attempts blocked
        for evil in ["https://evil.example/steal", "//evil.example/steal", "/\\evil.example", "///evil.example"]:
            redir_resp = c2.post(
                f"/login?next={evil}",
                data={"csrf_token": l_csrf, "username": "student_a", "password": "StudentPass123!"},
            )
            assert redir_resp.status_code == 302
            assert redir_resp.headers["Location"].endswith("/")
            # Log out to test next payload
            home_tok = extract_csrf(c2.get("/").data)
            c2.post("/logout", data={"csrf_token": home_tok})
            l_csrf = extract_csrf(c2.get("/login").data)

        # Safe relative next URL allowed & Set-Cookie flags verified
        limiter.reset()
        good_login = c2.post(
            "/login?next=/?q=Sem5",
            data={"csrf_token": l_csrf, "username": "student_a", "password": "StudentPass123!"},
        )
        assert good_login.status_code == 302
        assert good_login.headers["Location"].endswith("/?q=Sem5")
        cookies = good_login.headers.getlist("Set-Cookie")
        assert any("HttpOnly" in ck and "SameSite=Lax" in ck for ck in cookies), f"Cookies: {cookies}"

        # Dashboard shows signed-in username and logout
        dash_student = c2.get("/")
        assert dash_student.status_code == 200
        assert b"student_a" in dash_student.data
        assert b"/logout" in dash_student.data
        print("[PASS] Generic login errors, inactive rejection, open-redirect prevention, and cookie security verified")

        # 5. Legacy V1 namespace remains admin-only + Student upload via AJAX X-CSRFToken + cross-session CSRF
        admin_client = flask_app.test_client()
        ac_csrf = extract_csrf(admin_client.get("/login").data)
        assert (
            admin_client.post(
                "/login",
                data={"csrf_token": ac_csrf, "username": "sec_admin", "password": "AdminSecret123!"},
            ).status_code
            == 302
        )
        admin_dash_csrf = extract_csrf(admin_client.get("/").data)

        # Create a legacy V1 file directly in storage for legacy admin-only verification
        legacy_key = storage.upload("IT", "5", "legacy_note.txt", io.BytesIO(b"legacy secret"))

        # Student is blocked from legacy V1 namespace endpoints (403)
        student_dash = c2.get("/")
        assert b"legacy_note.txt" not in student_dash.data
        student_csrf = extract_csrf(student_dash.data)
        assert c2.get("/legacy/files").status_code == 403
        assert c2.get("/legacy/download/" + legacy_key).status_code == 403
        assert c2.post("/legacy/delete/" + legacy_key, headers={"X-CSRFToken": student_csrf}).status_code == 403

        # Admin can access legacy V1 endpoints
        assert admin_client.get("/legacy/files").status_code == 200
        with admin_client.get("/legacy/download/" + legacy_key) as leg_r:
            assert leg_r.data == b"legacy secret"
        assert admin_client.post("/legacy/delete/" + legacy_key, headers={"X-CSRFToken": admin_dash_csrf}).status_code == 302

        # Student can upload & delete their own file via AJAX X-CSRFToken header
        up_ajax = c2.post(
            "/upload",
            headers={"X-CSRFToken": student_csrf},
            data={"department": "IT", "semester": "5", "file": (io.BytesIO(b"student note"), "student_note.txt")},
        )
        assert up_ajax.status_code == 302
        from models import FileRecord

        with flask_app.app_context():
            rec = FileRecord.query.filter_by(original_filename="student_note.txt").first()
            assert rec is not None
            rec_id = rec.id

        # Cross-session CSRF rejected
        assert (
            admin_client.post(
                f"/delete/{rec_id}",
                headers={"X-CSRFToken": student_csrf},
            ).status_code
            == 403
        )

        # Student delete via AJAX X-CSRFToken succeeds
        assert (
            c2.post(
                f"/delete/{rec_id}",
                headers={"X-CSRFToken": student_csrf},
            ).status_code
            == 302
        )
        print("[PASS] Legacy admin-only protection, AJAX X-CSRFToken, and cross-session CSRF rejection verified")

        # 6. Logout and session/CSRF invalidation
        assert c2.post("/logout", data={"csrf_token": student_csrf}).status_code == 302
        assert c2.get("/").status_code == 302  # Session cleared -> redirected to /login
        # Pre-logout CSRF token no longer valid
        assert c2.post("/logout", data={"csrf_token": student_csrf}).status_code == 403
        print("[PASS] Logout invalidates session and pre-logout CSRF tokens")

        # 7. Login (per-IP 10/min & per-account 5/min) and Registration (5/hr) rate limiting + AuditLog
        limiter.reset()
        rl_client = flask_app.test_client()
        rl_csrf = extract_csrf(rl_client.get("/login").data)
        ip_statuses = []
        for idx in range(11):
            r = rl_client.post(
                "/login",
                data={"csrf_token": rl_csrf, "username": f"probe_user_{idx}", "password": "WrongPassword!"},
            )
            ip_statuses.append(r.status_code)
        assert ip_statuses[:10] == [401] * 10, f"Unexpected per-IP statuses: {ip_statuses}"
        assert ip_statuses[10] == 429, f"Expected 429 on 11th login attempt from IP, got {ip_statuses}"

        limiter.reset()
        acct_statuses = []
        for _ in range(6):
            r = rl_client.post(
                "/login",
                data={"csrf_token": rl_csrf, "username": "student_a", "password": "WrongPassword!"},
            )
            acct_statuses.append(r.status_code)
        assert acct_statuses[:5] == [401] * 5, f"Unexpected per-account statuses: {acct_statuses}"
        assert acct_statuses[5] == 429, f"Expected 429 on 6th attempt for same account, got {acct_statuses}"

        # Registration rate limit (5 per hour -> 6th blocked with 429)
        limiter.reset()
        reg_rl_csrf = extract_csrf(rl_client.get("/register").data)
        reg_statuses = []
        for _ in range(6):
            r = rl_client.post(
                "/register",
                data={
                    "csrf_token": reg_rl_csrf,
                    "username": "x",  # triggers 400 validation without polluting DB
                    "email": "bad",
                    "department": "IT",
                    "password": "123",
                },
            )
            reg_statuses.append(r.status_code)
        assert reg_statuses[:5] == [400] * 5, f"Unexpected register statuses: {reg_statuses}"
        assert reg_statuses[5] == 429, f"Expected 429 on 6th registration attempt, got {reg_statuses}"

        with flask_app.app_context():
            assert AuditLog.query.filter_by(action="LOGIN_SUCCESS").count() >= 2
            assert AuditLog.query.filter_by(action="LOGIN_FAILED").count() >= 3
            assert AuditLog.query.filter_by(action="LOGOUT").count() >= 1

        print("[PASS] Login (10/min) and Registration (5/hr) rate limiting + AuditLog events verified")


if __name__ == "__main__":
    run_security_tests()
    print("Auth V2 security tests passed")
