import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

import storage
from models import AuditLog, User, UserSession, db

auth_bp = Blueprint("auth", __name__)
limiter = Limiter(key_func=get_remote_address, default_limits=[])

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _login_account_key() -> str:
    """Rate-limit key scoped to submitted login identifier (or client IP if blank)."""
    ident = (request.form.get("username") or "").strip().lower()
    if ident:
        return f"acct:{ident}"
    return f"ip:{get_remote_address()}"


def is_safe_redirect_url(target: str | None) -> bool:
    """Allow only same-origin relative HTTP(S) redirects to prevent open redirects."""
    if not target:
        return False
    cleaned = target.strip()
    if not cleaned or "\\" in cleaned or cleaned.startswith("//"):
        return False
    if any(ord(ch) < 32 for ch in cleaned):
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, cleaned))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["REGISTER_RATE_LIMIT"], methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    reg_enabled = bool(current_app.config.get("REGISTRATION_ENABLED", True))
    invite_secret = current_app.config.get("REGISTRATION_INVITE_CODE", "")
    invite_required = bool(invite_secret)

    if request.method == "GET":
        return render_template(
            "register.html",
            departments=storage.departments,
            registration_enabled=reg_enabled,
            invite_required=invite_required,
            form_data={},
        )

    if not reg_enabled:
        db.session.add(
            AuditLog(action="REGISTER_BLOCKED", detail="Registration attempted while disabled")
        )
        db.session.commit()
        return (
            render_template(
                "register.html",
                departments=storage.departments,
                registration_enabled=False,
                invite_required=invite_required,
                error="New account registration is currently disabled.",
                form_data={},
            ),
            403,
        )

    username = (request.form.get("username") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    department = (request.form.get("department") or "").strip()
    password = request.form.get("password") or ""
    confirm_password = request.form.get("confirm_password")
    invite_code = (request.form.get("invite_code") or "").strip()

    form_data = {"username": username, "email": email, "department": department}

    def fail(msg: str, status: int = 400):
        return (
            render_template(
                "register.html",
                departments=storage.departments,
                registration_enabled=reg_enabled,
                invite_required=invite_required,
                error=msg,
                form_data=form_data,
            ),
            status,
        )

    if invite_required and not hmac.compare_digest(invite_code, invite_secret):
        db.session.add(
            AuditLog(action="REGISTER_FAILED", detail=f"Invalid invite code for '{username}'")
        )
        db.session.commit()
        return fail("Invalid or missing invitation code.", 403)

    if not USERNAME_RE.fullmatch(username):
        return fail("Username must be 3–64 characters using letters, numbers, '.', '_', or '-'.")

    if not EMAIL_RE.fullmatch(email) or len(email) > 120:
        return fail("Please enter a valid email address.")

    if department not in storage.departments:
        return fail("Please choose a valid department.")

    if len(password) < 8 or len(password) > 128:
        return fail("Password must be between 8 and 128 characters long.")

    if confirm_password is not None and password != confirm_password:
        return fail("Passwords do not match.")

    existing = User.query.filter((User.username == username) | (User.email == email)).first()
    if existing:
        db.session.add(
            AuditLog(action="REGISTER_FAILED", detail=f"Duplicate username/email for '{username}'")
        )
        db.session.commit()
        return fail("An account with that username or email already exists.", 409)

    # Always force newly registered accounts to 'student' role (ignore any submitted role)
    user = User(
        username=username,
        email=email,
        role="student",
        department=department,
        storage_quota_bytes=current_app.config["DEFAULT_USER_QUOTA_BYTES"],
        is_active=True,
    )
    try:
        user.set_password(password)
        db.session.add(user)
        db.session.flush()
        db.session.add(
            AuditLog(
                user_id=user.id,
                action="REGISTER",
                detail=f"Registered student '{username}' ({department})",
            )
        )
        db.session.commit()
    except (ValueError, IntegrityError, SQLAlchemyError):
        db.session.rollback()
        return fail("Could not complete registration. Please try again.", 400)

    flash("Account created successfully. Please sign in.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["AUTH_RATE_LIMIT"], methods=["POST"])
@limiter.limit(
    lambda: current_app.config["AUTH_ACCOUNT_RATE_LIMIT"],
    key_func=_login_account_key,
    methods=["POST"],
)
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    next_url = request.args.get("next") or request.form.get("next") or ""
    reg_enabled = bool(current_app.config.get("REGISTRATION_ENABLED", True))

    if request.method == "GET":
        return render_template(
            "login.html",
            next_url=next_url if is_safe_redirect_url(next_url) else "",
            registration_enabled=reg_enabled,
        )

    identifier = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    now = datetime.now(timezone.utc)

    user = None
    if identifier:
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

    # Check persistent SQLite lockout, inactive state, and password uniformly
    locked = user is not None and user.is_locked(now)
    password_ok = user is not None and not locked and user.check_password(password)
    if user is None or not user.is_active or locked or not password_ok:
        action = "ACCOUNT_LOCKED" if locked else "LOGIN_FAILED"
        if user is not None and user.is_active and not locked and not password_ok:
            user.failed_login_count = (user.failed_login_count or 0) + 1
            max_attempts = int(current_app.config.get("MAX_FAILED_LOGINS", 5))
            if user.failed_login_count >= max_attempts:
                lock_secs = int(current_app.config.get("ACCOUNT_LOCKOUT_SECONDS", 900))
                user.locked_until = now + timedelta(seconds=lock_secs)
                action = "ACCOUNT_LOCKED"

        db.session.add(
            AuditLog(
                user_id=user.id if user else None,
                action=action,
                detail="Failed login attempt",
            )
        )
        db.session.commit()
        return (
            render_template(
                "login.html",
                error="Invalid username/email or password.",
                next_url=next_url if is_safe_redirect_url(next_url) else "",
                registration_enabled=reg_enabled,
            ),
            401,
        )

    # Clear failed-login counters and rotate CSRF/session state on authentication
    user.failed_login_count = 0
    user.locked_until = None
    session.pop("csrf_token", None)

    abs_seconds = int(current_app.config.get("SESSION_ABSOLUTE_TIMEOUT_SECONDS", 8 * 3600))
    sid = secrets.token_urlsafe(24)
    user_session = UserSession(
        id=sid,
        user_id=user.id,
        session_version=user.session_version,
        issued_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(seconds=abs_seconds),
        revoked=False,
    )
    db.session.add(user_session)
    db.session.add(
        AuditLog(
            user_id=user.id,
            actor_username=user.username,
            action="LOGIN_SUCCESS",
            target_label=user.username,
            result="success",
            detail=f"User '{user.username}' ({user.role}) signed in",
        )
    )
    db.session.commit()

    login_user(user, remember=False)
    session.permanent = True
    session["_sid"] = sid
    session["_sv"] = user.session_version
    now_epoch = int(now.timestamp())
    session["_auth_issued_at"] = now_epoch
    session["_auth_last_seen"] = now_epoch
    session["_reauth_at"] = now_epoch

    target = next_url if is_safe_redirect_url(next_url) else url_for("index")
    return redirect(target)


@auth_bp.route("/reauth", methods=["GET", "POST"])
@login_required
@limiter.limit(lambda: current_app.config["AUTH_RATE_LIMIT"], methods=["POST"])
def reauth():
    """Require fresh password confirmation before sensitive administrative actions."""
    next_url = request.args.get("next") or request.form.get("next") or ""
    safe_next = next_url if is_safe_redirect_url(next_url) else url_for("index")

    if request.method == "GET":
        return render_template("reauth.html", next_url=safe_next)

    password = request.form.get("password") or ""
    if not current_user.check_password(password):
        db.session.add(
            AuditLog(
                user_id=current_user.id,
                actor_username=current_user.username,
                action="REAUTH_FAILED",
                target_label=current_user.username,
                result="failed",
                detail="Reauthentication password mismatch",
            )
        )
        db.session.commit()
        return render_template("reauth.html", next_url=safe_next, error="Incorrect password."), 401

    session.pop("csrf_token", None)
    session["_reauth_at"] = int(datetime.now(timezone.utc).timestamp())
    db.session.add(
        AuditLog(
            user_id=current_user.id,
            actor_username=current_user.username,
            action="REAUTH_SUCCESS",
            target_label=current_user.username,
            result="success",
            detail="Admin reauthenticated for sensitive actions",
        )
    )
    db.session.commit()
    flash("Identity confirmed.", "success")
    return redirect(safe_next)


@auth_bp.post("/logout")
@login_required
def logout():
    now = datetime.now(timezone.utc)
    sid = session.get("_sid")
    if sid:
        rec = db.session.get(UserSession, sid)
        if rec is not None and not rec.revoked:
            rec.revoked = True
            rec.revoked_at = now

    db.session.add(
        AuditLog(
            user_id=current_user.id,
            actor_username=current_user.username,
            action="LOGOUT",
            target_label=current_user.username,
            result="success",
            detail=f"User '{current_user.username}' signed out",
        )
    )
    db.session.commit()
    logout_user()
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))
