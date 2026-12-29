import contextlib
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import click
from flask import Flask, abort, current_app, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from flask_login import LoginManager, current_user, login_required, logout_user
from flask_wtf.csrf import CSRFError, CSRFProtect
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.middleware.proxy_fix import ProxyFix

import storage
from admin import admin_bp, build_reconciliation_report
from auth import auth_bp, limiter
from config import Config, generate_secret_key
from models import (
    ACTIVE_RESERVATION_STATES,
    AuditLog,
    FileRecord,
    UploadReservation,
    User,
    UserSession,
    as_utc,
    db,
    migrate_sqlite_schema,
    run_atomic_sqlite_tx,
)

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' blob: data:; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "object-src 'none'"
)


class TrustedProxyMiddleware:
    """Apply ProxyFix only when explicitly enabled and REMOTE_ADDR is a verified proxy."""

    def __init__(self, wsgi_app, flask_app: Flask):
        self.raw_app = wsgi_app
        self.flask_app = flask_app

    def __call__(self, environ, start_response):
        if not self.flask_app.config.get("TRUST_PROXY_HEADERS", False):
            return self.raw_app(environ, start_response)

        remote_ip = environ.get("REMOTE_ADDR", "")
        trusted_ips = self.flask_app.config.get("TRUSTED_PROXY_IPS", set())
        if remote_ip not in trusted_ips:
            # Strip spoofed forwarded headers from untrusted origins
            cleaned = dict(environ)
            for key in (
                "HTTP_X_FORWARDED_FOR",
                "HTTP_X_FORWARDED_PROTO",
                "HTTP_X_FORWARDED_HOST",
                "HTTP_X_FORWARDED_PORT",
                "HTTP_X_FORWARDED_PREFIX",
            ):
                cleaned.pop(key, None)
            return self.raw_app(cleaned, start_response)

        proxied = ProxyFix(
            self.raw_app,
            x_for=int(self.flask_app.config.get("PROXY_FIX_X_FOR", 1)),
            x_proto=int(self.flask_app.config.get("PROXY_FIX_X_PROTO", 1)),
            x_host=0,
            x_port=0,
            x_prefix=0,
        )
        return proxied(environ, start_response)


app = Flask(__name__)
app.config.from_object(Config)
app.wsgi_app = TrustedProxyMiddleware(app.wsgi_app, app)

db.init_app(app)
csrf = CSRFProtect(app)
limiter.init_app(app)

login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to access CloudVault."
login_manager.login_message_category = "info"
login_manager.session_protection = "strong"
login_manager.init_app(app)


@login_manager.user_loader
def load_user(user_id: str):
    """Load user for Flask-Login, rejecting inactive/suspended accounts."""
    try:
        user = db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None
    if user is None or not user.is_active:
        return None
    return user


app.register_blueprint(auth_bp)
app.register_blueprint(admin_bp)


@app.before_request
def enforce_session_security():
    """Enforce idle/absolute timeouts and server-side session revocation."""
    if request.endpoint == "static" or not current_user.is_authenticated:
        return None

    sid = session.get("_sid")
    sv = session.get("_sv")
    issued_at = session.get("_auth_issued_at")
    last_seen = session.get("_auth_last_seen")
    now_epoch = int(time.time())
    now_dt = datetime.now(timezone.utc)

    idle_limit = int(app.config.get("SESSION_IDLE_TIMEOUT_SECONDS", 1800))
    abs_limit = int(app.config.get("SESSION_ABSOLUTE_TIMEOUT_SECONDS", 28800))

    user_session = db.session.get(UserSession, sid) if sid else None

    revoked_or_invalid = (
        not sid
        or user_session is None
        or user_session.revoked
        or user_session.user_id != current_user.id
        or sv != current_user.session_version
        or not current_user.is_active
        or issued_at is None
        or last_seen is None
    )

    expired = (
        not revoked_or_invalid
        and (
            (now_epoch - int(issued_at) > abs_limit)
            or (now_epoch - int(last_seen) > idle_limit)
            or (as_utc(user_session.expires_at) <= now_dt)
        )
    )

    if revoked_or_invalid or expired:
        if user_session is not None and not user_session.revoked:
            user_session.revoked = True
            user_session.revoked_at = now_dt
            db.session.commit()
        logout_user()
        session.clear()
        flash("Your session has expired or been revoked. Please sign in again.", "info")
        return redirect(url_for("auth.login"))

    session["_auth_last_seen"] = now_epoch
    session.modified = True
    return None


@app.after_request
def add_security_headers(response):
    """Apply defensive security headers and disable caching on sensitive responses."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    response.headers.setdefault("Content-Security-Policy", CSP_POLICY)

    if app.config.get("SESSION_COOKIE_SECURE"):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )

    if request.endpoint != "static":
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0, private"
        )
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    return response


def _sqlite_db_path() -> Path | None:
    uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    if not uri.startswith("sqlite:///"):
        return None
    raw_path = uri[len("sqlite:///"):]
    if raw_path == ":memory:":
        return None
    return Path(raw_path)


def _ensure_db_dir() -> None:
    db_path = _sqlite_db_path()
    if db_path is not None:
        db_path.parent.mkdir(parents=True, exist_ok=True)


@app.cli.command("init-db")
def init_db_command():
    """Initialize SQLite database tables and apply safe additive migrations."""
    _ensure_db_dir()
    changes = migrate_sqlite_schema()
    msg = f"Initialized database at {app.config['SQLALCHEMY_DATABASE_URI']}"
    if changes:
        msg += f" (migrated: {', '.join(changes)})"
    click.echo(msg)


@app.cli.command("migrate-db")
@click.option("--backup-dir", default=None, help="Directory for pre-migration SQLite backup.")
def migrate_db_command(backup_dir: str | None):
    """Back up an existing SQLite database and apply additive Phase 4 schema migrations."""
    db_path = _sqlite_db_path()
    if db_path is not None and db_path.exists():
        bdir = Path(backup_dir) if backup_dir else Path(app.config["BACKUP_DIR"])
        bdir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_target = bdir / f"pre_migrate_{stamp}.db"
        with contextlib.closing(sqlite3.connect(db_path)) as src, contextlib.closing(
            sqlite3.connect(backup_target)
        ) as dst:
            src.backup(dst)
        click.echo(f"Pre-migration backup created at {backup_target}")

    _ensure_db_dir()
    changes = migrate_sqlite_schema()
    if db_path is not None and db_path.exists():
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if ic != "ok":
                raise click.ClickException(f"Post-migration integrity check failed: {ic}")

    click.echo(f"Migration complete. Applied: {', '.join(changes) if changes else 'none (already up to date)'}")


@app.cli.command("create-admin")
@click.option("--username", prompt=True, help="Admin username (min 3 characters).")
@click.option("--email", prompt=True, help="Admin email address.")
@click.option(
    "--password",
    prompt=True,
    hide_input=True,
    confirmation_prompt=True,
    envvar="CLOUDVAULT_ADMIN_PASSWORD",
    help="Admin password (min 8 characters).",
)
def create_admin_command(username: str, email: str, password: str):
    """Create a privileged admin user without hardcoding credentials."""
    clean_user = username.strip()
    clean_email = email.strip().lower()

    if len(clean_user) < 3 or len(clean_user) > 64:
        raise click.ClickException("Username must be between 3 and 64 characters.")
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        raise click.ClickException("Provide a valid email address.")

    _ensure_db_dir()
    db.create_all()

    existing = User.query.filter(
        (User.username == clean_user) | (User.email == clean_email)
    ).first()
    if existing:
        raise click.ClickException("A user with that username or email already exists.")

    admin = User(
        username=clean_user,
        email=clean_email,
        role="admin",
        department="Other",
        storage_quota_bytes=app.config["DEFAULT_USER_QUOTA_BYTES"],
        is_active=True,
    )
    try:
        admin.set_password(password)
        db.session.add(admin)
        db.session.flush()
        db.session.add(
            AuditLog(
                user_id=admin.id,
                action="ADMIN_CREATED",
                detail=f"Admin account '{clean_user}' created via CLI",
            )
        )
        db.session.commit()
    except (ValueError, IntegrityError, SQLAlchemyError) as exc:
        db.session.rollback()
        raise click.ClickException(f"Failed to create admin: {exc}") from exc

    click.echo(f"Admin user '{clean_user}' created successfully (id={admin.id}).")


@app.cli.command("backup-db")
@click.option("--dest", default=None, help="Backup directory override.")
def backup_db_command(dest: str | None):
    """Create a consistent online backup of the SQLite database."""
    db_path = _sqlite_db_path()
    if db_path is None or not db_path.exists():
        raise click.ClickException("No local file-based SQLite database found to back up.")

    backup_dir = Path(dest) if dest else Path(app.config["BACKUP_DIR"])
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    target = backup_dir / f"cloudvault_{stamp}.db"

    with contextlib.closing(sqlite3.connect(db_path)) as src, contextlib.closing(
        sqlite3.connect(target)
    ) as dst:
        src.backup(dst)

    click.echo(f"Database backed up to {target}")


@app.cli.command("restore-db")
@click.option("--source", required=True, help="Path to SQLite backup file to restore from.")
def restore_db_command(source: str):
    """Verify integrity of a SQLite backup and restore it to the active database."""
    src_path = Path(source)
    if not src_path.is_file():
        raise click.ClickException(f"Backup file not found: {src_path}")

    with contextlib.closing(sqlite3.connect(src_path)) as check_conn:
        integrity = check_conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise click.ClickException(f"Backup failed integrity check: {integrity}")

    db_path = _sqlite_db_path()
    if db_path is None:
        raise click.ClickException("Restore is only supported for file-based SQLite databases.")

    _ensure_db_dir()
    db.session.remove()
    db.engine.dispose()

    with contextlib.closing(sqlite3.connect(src_path)) as src, contextlib.closing(
        sqlite3.connect(db_path)
    ) as dst:
        src.backup(dst)

    click.echo(f"Database restored from {src_path} to {db_path}")


@app.cli.command("reconcile-storage")
def reconcile_storage_command():
    """Dry-run reconciliation reporting stale reservations, orphan objects, and missing objects."""
    report = build_reconciliation_report()
    click.echo(
        f"[DRY-RUN RECONCILE] stale_reservations={len(report['stale_reservations'])}, "
        f"orphan_objects={len(report['orphan_objects'])}, "
        f"missing_objects={len(report['missing_objects'])}"
    )
    for item in report["stale_reservations"]:
        click.echo(f"  STALE RESERVATION: id={item['id']} status={item['status']} key={item['storage_key']} bytes={item['size_bytes']}")
    for item in report["orphan_objects"]:
        click.echo(f"  ORPHAN OBJECT: key={item['storage_key']} bytes={item['size_bytes']}")
    for item in report["missing_objects"]:
        click.echo(f"  MISSING OBJECT: file_id={item['file_id']} key={item['storage_key']}")
    click.echo("Dry-run complete. No objects or database records were modified.")


@app.cli.command("generate-secret")
def generate_secret_command():
    """Generate a cryptographically secure 256-bit hex SECRET_KEY via secrets CSPRNG."""
    click.echo(generate_secret_key())


@app.errorhandler(CSRFError)
def handle_csrf_error(_error):
    return "CSRF token missing or invalid.", 403


@app.errorhandler(429)
def handle_rate_limit(_error):
    return "Too many attempts. Please wait a moment and try again.", 429


@app.get("/")
@login_required
def index():
    q = request.args.get("q", "").strip()
    user_files = (
        FileRecord.query.filter(FileRecord.user_id == current_user.id)
        .order_by(FileRecord.department, FileRecord.semester, FileRecord.original_filename)
        .all()
    )
    used_bytes = sum(rec.size_bytes for rec in user_files)
    reserved_bytes = current_user.reserved_bytes()
    quota_bytes = int(current_user.storage_quota_bytes)
    available_bytes = max(0, quota_bytes - used_bytes - reserved_bytes)

    if q:
        q_cf = q.casefold()
        rows = [
            rec
            for rec in user_files
            if q_cf in f"{rec.department} {rec.semester} {rec.original_filename}".casefold()
        ]
    else:
        rows = user_files

    return render_template(
        "index.html",
        rows=rows,
        q=q,
        total=sum(rec.size_bytes for rec in rows),
        used_bytes=used_bytes,
        reserved_bytes=reserved_bytes,
        available_bytes=available_bytes,
        quota_bytes=quota_bytes,
        user_file_count=len(user_files),
        max_files_per_user=int(app.config["MAX_FILES_PER_USER"]),
        departments=storage.departments,
        mode="AWS S3" if storage.bucket else "Local disk",
    )


def _reserve_upload_slot(user_id: int, dept: str, sem: str, name: str, ext: str, size_bytes: int):
    """Atomically reserve user quota, file-count, and global capacity under BEGIN IMMEDIATE."""
    retries = int(app.config.get("SQLITE_LOCK_RETRIES", 10))
    ttl = int(app.config.get("RESERVATION_TTL_SECONDS", 300))
    max_files = int(app.config.get("MAX_FILES_PER_USER", 100))
    global_cap = int(app.config.get("GLOBAL_MAX_STORAGE_BYTES", 5 * 1024 * 1024 * 1024))
    backend = "s3" if storage.bucket else "local"

    def _tx():
        user = db.session.get(User, user_id)
        if user is None or not user.is_active:
            return None, ("Account inactive or missing.", 403)

        used = (
            db.session.query(func.coalesce(func.sum(FileRecord.size_bytes), 0))
            .filter(FileRecord.user_id == user_id)
            .scalar()
            or 0
        )
        reserved = (
            db.session.query(func.coalesce(func.sum(UploadReservation.size_bytes), 0))
            .filter(
                UploadReservation.user_id == user_id,
                UploadReservation.status.in_(ACTIVE_RESERVATION_STATES),
            )
            .scalar()
            or 0
        )
        committed_files = (
            db.session.query(func.count(FileRecord.id))
            .filter(FileRecord.user_id == user_id)
            .scalar()
            or 0
        )
        reserved_files = (
            db.session.query(func.count(UploadReservation.id))
            .filter(
                UploadReservation.user_id == user_id,
                UploadReservation.status.in_(ACTIVE_RESERVATION_STATES),
            )
            .scalar()
            or 0
        )
        global_used = (
            db.session.query(func.coalesce(func.sum(FileRecord.size_bytes), 0)).scalar() or 0
        )
        global_reserved = (
            db.session.query(func.coalesce(func.sum(UploadReservation.size_bytes), 0))
            .filter(UploadReservation.status.in_(ACTIVE_RESERVATION_STATES))
            .scalar()
            or 0
        )

        if int(used) + int(reserved) + size_bytes > int(user.storage_quota_bytes):
            db.session.add(
                AuditLog(
                    user_id=user_id,
                    actor_username=user.username,
                    action="QUOTA_EXCEEDED",
                    target_label=name,
                    result="blocked",
                    detail=f"Rejected {name} ({size_bytes} bytes); quota={user.storage_quota_bytes}",
                )
            )
            return None, ("Storage quota exceeded.", 413)

        if int(committed_files) + int(reserved_files) + 1 > max_files:
            db.session.add(
                AuditLog(
                    user_id=user_id,
                    actor_username=user.username,
                    action="FILE_LIMIT_EXCEEDED",
                    target_label=name,
                    result="blocked",
                    detail=f"Rejected {name}; max_files={max_files}",
                )
            )
            return None, ("Maximum file count limit reached.", 413)

        if int(global_used) + int(global_reserved) + size_bytes > global_cap:
            db.session.add(
                AuditLog(
                    user_id=user_id,
                    actor_username=user.username,
                    action="GLOBAL_QUOTA_EXCEEDED",
                    target_label=name,
                    result="blocked",
                    detail=f"Rejected {name} ({size_bytes} bytes); global_cap={global_cap}",
                )
            )
            return None, ("Global storage capacity limit reached.", 507)

        now = datetime.now(timezone.utc)
        key = storage.build_user_key(user_id, dept, sem, name)
        res_id = uuid4().hex
        db.session.add(
            UploadReservation(
                id=res_id,
                user_id=user_id,
                storage_key=key,
                original_filename=name,
                department=dept,
                semester=f"Sem{sem}",
                extension=ext,
                size_bytes=size_bytes,
                storage_backend=backend,
                status="RESERVED",
                expires_at=now + timedelta(seconds=ttl),
            )
        )
        return (res_id, key), None

    return run_atomic_sqlite_tx(_tx, max_retries=retries)


def finalize_upload_reservation(res_id: str, user_id: int) -> int:
    """Finalize a RESERVED upload exactly once into FileRecord under BEGIN IMMEDIATE."""
    retries = int(app.config.get("SQLITE_LOCK_RETRIES", 10))

    def _tx():
        res = db.session.get(UploadReservation, res_id)
        if res is None or res.user_id != user_id:
            raise RuntimeError("Upload reservation not found")
        if res.status == "FINALIZED":
            existing = FileRecord.query.filter_by(storage_key=res.storage_key).first()
            return existing.id if existing else 0
        if res.status != "RESERVED":
            raise RuntimeError(f"Reservation in invalid state: {res.status}")

        record = FileRecord(
            user_id=user_id,
            storage_key=res.storage_key,
            original_filename=res.original_filename,
            department=res.department,
            semester=res.semester,
            extension=res.extension,
            size_bytes=res.size_bytes,
            storage_backend=res.storage_backend,
        )
        db.session.add(record)
        db.session.flush()
        res.status = "FINALIZED"
        res.finalized_at = datetime.now(timezone.utc)
        owner = db.session.get(User, user_id)
        db.session.add(
            AuditLog(
                user_id=user_id,
                actor_username=owner.username if owner else None,
                action="UPLOAD",
                target_key=res.storage_key,
                target_label=res.original_filename,
                result="success",
                detail=f"Uploaded file_id={record.id} ({res.original_filename}, {res.size_bytes} bytes)",
            )
        )
        return record.id

    return run_atomic_sqlite_tx(_tx, max_retries=retries)


def _release_or_mark_cleanup(res_id: str, key: str, user_id: int, action: str, reason: str) -> None:
    """Release failed reservation only after storage absence is verified; else mark CLEANUP_PENDING."""
    cleaned = storage.verify_absent_or_delete_user_file(key, user_id)
    retries = int(app.config.get("SQLITE_LOCK_RETRIES", 10))

    def _tx():
        res = db.session.get(UploadReservation, res_id)
        log_action = action
        if res is not None and res.status == "RESERVED":
            if cleaned:
                res.status = "RELEASED"
                res.released_at = datetime.now(timezone.utc)
            else:
                res.status = "CLEANUP_PENDING"
                log_action = "UPLOAD_CLEANUP_PENDING"
            res.error_detail = reason[:255]
        owner = db.session.get(User, user_id)
        db.session.add(
            AuditLog(
                user_id=user_id,
                actor_username=owner.username if owner else None,
                action=log_action,
                target_key=key,
                target_label=res.original_filename if res else key.rsplit("/", 1)[-1],
                result="failed",
                detail=reason[:255],
            )
        )

    try:
        run_atomic_sqlite_tx(_tx, max_retries=retries)
    except SQLAlchemyError:
        db.session.rollback()


@app.post("/upload")
@login_required
@limiter.limit(lambda: current_app.config["UPLOAD_RATE_LIMIT"], methods=["POST"])
def upload():
    dept = (request.form.get("department") or "").strip()
    sem = (request.form.get("semester") or "").strip()
    if dept not in storage.departments or sem not in {"1", "2", "3", "4", "5", "6", "7", "8"}:
        abort(400, "Invalid department or semester.")

    if "file" not in request.files:
        abort(400, "No file selected.")
    item = request.files["file"]

    try:
        name, ext, data = storage.validate_upload_file(
            item.filename or "",
            item.stream,
            int(app.config["MAX_CONTENT_LENGTH"]),
            tuple(app.config["ALLOWED_EXTENSIONS"]),
        )
    except storage.UploadValidationError as err:
        return err.message, err.status_code

    user_id = int(current_user.id)
    size_bytes = len(data)

    # Phase 1: Short atomic quota reservation (NO storage/S3 I/O while holding DB write lock)
    try:
        reserved, err_resp = _reserve_upload_slot(user_id, dept, sem, name, ext, size_bytes)
    except SQLAlchemyError:
        return "Database busy or error during quota reservation.", 500

    if err_resp is not None:
        return err_resp

    res_id, key = reserved

    # Phase 2: Perform storage/S3 write outside DB lock, tracked as in-flight
    try:
        with storage.track_active_upload(res_id):
            storage.write_reserved_user_bytes(key, data, user_id=user_id)
    except Exception:
        _release_or_mark_cleanup(
            res_id, key, user_id, "UPLOAD_FAILED", f"Storage failure while uploading {name}"
        )
        return "Storage error while saving file.", 502

    # Phase 3: Short atomic finalization (exactly once)
    try:
        finalize_upload_reservation(res_id, user_id)
    except Exception:
        _release_or_mark_cleanup(
            res_id, key, user_id, "UPLOAD_FAILED", f"Database failure while finalizing {name}"
        )
        return "Database error while saving file metadata.", 500

    return redirect("/")


@app.get("/download/<int:file_id>")
@login_required
def download(file_id: int):
    record = db.session.get(FileRecord, file_id)
    if record is None:
        abort(404)
    if record.user_id != current_user.id:
        db.session.add(
            AuditLog(
                user_id=current_user.id,
                actor_username=current_user.username,
                action="ACCESS_DENIED",
                target_key=record.storage_key,
                target_label=record.original_filename,
                result="denied",
                detail=f"Unauthorized download attempt on file_id={file_id}",
            )
        )
        db.session.commit()
        abort(403)

    target = storage.download_user_file(record.storage_key, record.original_filename, current_user.id)
    if not storage.bucket and not Path(target).is_file():
        abort(404)

    db.session.add(
        AuditLog(
            user_id=current_user.id,
            actor_username=current_user.username,
            action="DOWNLOAD",
            target_key=record.storage_key,
            target_label=record.original_filename,
            result="success",
            detail=f"Downloaded file_id={record.id} ({record.original_filename})",
        )
    )
    db.session.commit()

    if storage.bucket:
        return redirect(target)
    return send_file(target, as_attachment=True, download_name=record.original_filename)


@app.post("/delete/<int:file_id>")
@login_required
def delete(file_id: int):
    user_id = int(current_user.id)
    retries = int(app.config.get("SQLITE_LOCK_RETRIES", 10))

    # Step 1: Atomic claim under BEGIN IMMEDIATE so concurrent deletes cannot double-run
    def _claim_tx():
        record = db.session.get(FileRecord, file_id)
        if record is None:
            prior = (
                AuditLog.query.filter_by(user_id=user_id, action="DELETE")
                .filter(AuditLog.detail.like(f"Deleted file_id={file_id} (%"))
                .first()
            )
            if prior is not None:
                return "ALREADY_DELETED", None
            return "NOT_FOUND", None

        if record.user_id != user_id:
            actor = db.session.get(User, user_id)
            db.session.add(
                AuditLog(
                    user_id=user_id,
                    actor_username=actor.username if actor else None,
                    action="ACCESS_DENIED",
                    target_key=record.storage_key,
                    target_label=record.original_filename,
                    result="denied",
                    detail=f"Unauthorized delete attempt on file_id={file_id}",
                )
            )
            return "FORBIDDEN", None

        if record.is_deleting:
            return "ALREADY_DELETED", None

        record.is_deleting = True
        return "CLAIMED", (record.storage_key, record.original_filename)

    status, payload = run_atomic_sqlite_tx(_claim_tx, max_retries=retries)
    if status == "NOT_FOUND":
        abort(404)
    if status == "FORBIDDEN":
        abort(403)
    if status == "ALREADY_DELETED":
        return redirect("/")

    key, fname = payload

    # Step 2: Delete storage object outside DB write lock
    try:
        storage.delete_user_file(key, user_id)
    except Exception:
        def _revert_tx():
            rec = db.session.get(FileRecord, file_id)
            if rec is not None:
                rec.is_deleting = False
            actor = db.session.get(User, user_id)
            db.session.add(
                AuditLog(
                    user_id=user_id,
                    actor_username=actor.username if actor else None,
                    action="DELETE_FAILED",
                    target_key=key,
                    target_label=fname,
                    result="failed",
                    detail=f"Storage failure while deleting file_id={file_id}",
                )
            )

        run_atomic_sqlite_tx(_revert_tx, max_retries=retries)
        return "Storage error while deleting file.", 502

    # Step 3: Remove DB FileRecord under BEGIN IMMEDIATE
    def _finalize_del_tx():
        rec = db.session.get(FileRecord, file_id)
        if rec is not None:
            db.session.delete(rec)
        actor = db.session.get(User, user_id)
        db.session.add(
            AuditLog(
                user_id=user_id,
                actor_username=actor.username if actor else None,
                action="DELETE",
                target_key=key,
                target_label=fname,
                result="success",
                detail=f"Deleted file_id={file_id} ({fname})",
            )
        )

    try:
        run_atomic_sqlite_tx(_finalize_del_tx, max_retries=retries)
    except SQLAlchemyError:
        return "Database error while deleting file record.", 500

    return redirect("/")


# --- Legacy V1 Admin-Only Routes (Preserved until Phase 6/Migration) ---

def _require_legacy_admin():
    if not current_user.is_active or current_user.role != "admin":
        db.session.add(
            AuditLog(
                user_id=current_user.id,
                actor_username=current_user.username,
                action="ADMIN_ACCESS_DENIED",
                target_label=request.path,
                result="denied",
                detail=f"Unauthorized legacy namespace {request.method} {request.path}",
            )
        )
        db.session.commit()
        abort(403, "Access to legacy shared files is restricted to administrators.")


@app.get("/legacy/files")
@login_required
def legacy_list():
    _require_legacy_admin()
    q = request.args.get("q", "").strip()
    return jsonify({"files": storage.files(q)})


@app.get("/legacy/download/<path:key>")
@login_required
def legacy_download(key):
    _require_legacy_admin()
    target = storage.download(key)
    if storage.bucket:
        return redirect(target)
    return send_file(target, as_attachment=True, download_name=target.name[33:])


@app.post("/legacy/delete/<path:key>")
@login_required
def legacy_delete(key):
    _require_legacy_admin()
    storage.delete(key)
    return redirect("/")


@app.errorhandler(ValueError)
def invalid(error):
    return "Invalid category or filename. Use a short filename.", 400


if __name__ == "__main__":
    app.run(host="127.0.0.1")
