import random
import sqlite3
import time
from datetime import datetime, timezone

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import CheckConstraint, event, func, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()

ACTIVE_RESERVATION_STATES = ("RESERVED", "CLEANUP_PENDING")


def as_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive SQLite datetimes to timezone-aware UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def run_atomic_sqlite_tx(fn, max_retries: int = 10):
    """Execute a short write transaction under SQLite BEGIN IMMEDIATE with bounded retries."""
    is_sqlite = db.engine.dialect.name == "sqlite"
    for attempt in range(max(1, int(max_retries))):
        try:
            db.session.rollback()
            if is_sqlite:
                db.session.execute(text("BEGIN IMMEDIATE"))
            result = fn()
            db.session.commit()
            return result
        except OperationalError as exc:
            db.session.rollback()
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt < max_retries - 1:
                delay = min(0.25, 0.015 * (2**attempt) + random.uniform(0, 0.015))
                time.sleep(delay)
                continue
            raise
        except Exception:
            db.session.rollback()
            raise


@event.listens_for(Engine, "connect")
def _configure_sqlite_pragmas(dbapi_connection, _connection_record):
    """Enable foreign keys, WAL journaling, and lock timeout for SQLite."""
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


class User(UserMixin, db.Model):
    """Registered CloudVault user account with role, session version, and storage quota."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('student', 'admin')", name="ck_users_role"),
        CheckConstraint("storage_quota_bytes > 0", name="ck_users_quota_positive"),
        CheckConstraint("length(username) >= 3", name="ck_users_username_len"),
        CheckConstraint("session_version >= 1", name="ck_users_session_version"),
        CheckConstraint("failed_login_count >= 0", name="ck_users_failed_logins"),
    )

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False, default="student")
    department = db.Column(db.String(16), nullable=False, default="Other")
    storage_quota_bytes = db.Column(db.Integer, nullable=False, default=50 * 1024 * 1024)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    session_version = db.Column(db.Integer, nullable=False, default=1)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    files = db.relationship(
        "FileRecord",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    reservations = db.relationship(
        "UploadReservation",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    sessions = db.relationship(
        "UserSession",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    audit_logs = db.relationship(
        "AuditLog",
        back_populates="user",
        passive_deletes=True,
    )

    def set_password(self, raw_password: str) -> None:
        """Hash password and rotate session_version to revoke older sessions."""
        if not raw_password or len(raw_password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        self.password_hash = generate_password_hash(raw_password)
        self.session_version = (self.session_version or 1) + 1
        if self.id is not None:
            UserSession.query.filter_by(user_id=self.id, revoked=False).update(
                {"revoked": True, "revoked_at": datetime.now(timezone.utc)}
            )

    def check_password(self, raw_password: str) -> bool:
        """Verify plaintext password against stored hash."""
        return check_password_hash(self.password_hash, raw_password)

    def revoke_all_sessions(self) -> None:
        """Invalidate all existing sessions for this user."""
        self.session_version = (self.session_version or 1) + 1
        if self.id is not None:
            UserSession.query.filter_by(user_id=self.id, revoked=False).update(
                {"revoked": True, "revoked_at": datetime.now(timezone.utc)}
            )

    def suspend(self) -> None:
        """Deactivate account and revoke all active sessions immediately."""
        self.is_active = False
        self.revoke_all_sessions()

    def is_locked(self, now: datetime | None = None) -> bool:
        """Return True if persistent account lockout is currently active."""
        lock_dt = as_utc(self.locked_until)
        if lock_dt is None:
            return False
        ref = as_utc(now) or datetime.now(timezone.utc)
        return lock_dt > ref

    def used_bytes(self) -> int:
        """Return total committed stored bytes currently owned by this user."""
        total = (
            db.session.query(func.coalesce(func.sum(FileRecord.size_bytes), 0))
            .filter(FileRecord.user_id == self.id)
            .scalar()
        )
        return int(total or 0)

    def reserved_bytes(self) -> int:
        """Return total pending/cleanup-pending reserved bytes for this user."""
        total = (
            db.session.query(func.coalesce(func.sum(UploadReservation.size_bytes), 0))
            .filter(
                UploadReservation.user_id == self.id,
                UploadReservation.status.in_(ACTIVE_RESERVATION_STATES),
            )
            .scalar()
        )
        return int(total or 0)

    def file_count(self) -> int:
        """Return total committed file count owned by this user."""
        count = (
            db.session.query(func.count(FileRecord.id))
            .filter(FileRecord.user_id == self.id)
            .scalar()
        )
        return int(count or 0)

    def reserved_file_count(self) -> int:
        """Return count of active reservations for this user."""
        count = (
            db.session.query(func.count(UploadReservation.id))
            .filter(
                UploadReservation.user_id == self.id,
                UploadReservation.status.in_(ACTIVE_RESERVATION_STATES),
            )
            .scalar()
        )
        return int(count or 0)

    def remaining_quota_bytes(self) -> int:
        """Return remaining available quota bytes accounting for committed and reserved usage."""
        return max(0, int(self.storage_quota_bytes) - self.used_bytes() - self.reserved_bytes())


class UploadReservation(db.Model):
    """Persistent state-machine record for atomic quota reservations and crash recovery."""

    __tablename__ = "upload_reservations"
    __table_args__ = (
        CheckConstraint("size_bytes > 0", name="ck_res_size_positive"),
        CheckConstraint("storage_backend IN ('local', 's3')", name="ck_res_backend"),
        CheckConstraint(
            "status IN ('RESERVED', 'FINALIZED', 'RELEASED', 'CLEANUP_PENDING')",
            name="ck_res_status",
        ),
        CheckConstraint(
            "department IN ('IT', 'CSE', 'ECE', 'EE', 'ME', 'CE', 'Other')",
            name="ck_res_department",
        ),
        CheckConstraint(
            "semester IN ('Sem1', 'Sem2', 'Sem3', 'Sem4', 'Sem5', 'Sem6', 'Sem7', 'Sem8')",
            name="ck_res_semester",
        ),
    )

    id = db.Column(db.String(36), primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    storage_key = db.Column(db.String(512), unique=True, nullable=False)
    original_filename = db.Column(db.String(120), nullable=False)
    department = db.Column(db.String(16), nullable=False)
    semester = db.Column(db.String(8), nullable=False)
    extension = db.Column(db.String(10), nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False)
    storage_backend = db.Column(db.String(16), nullable=False)
    status = db.Column(db.String(24), nullable=False, default="RESERVED", index=True)
    error_detail = db.Column(db.String(255), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    finalized_at = db.Column(db.DateTime(timezone=True), nullable=True)
    released_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", back_populates="reservations")


class UserSession(db.Model):
    """Server-side session registry supporting immediate cookie revocation."""

    __tablename__ = "user_sessions"

    id = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    session_version = db.Column(db.Integer, nullable=False)
    issued_at = db.Column(db.DateTime(timezone=True), nullable=False)
    last_seen_at = db.Column(db.DateTime(timezone=True), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    revoked = db.Column(db.Boolean, nullable=False, default=False, index=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", back_populates="sessions")


class FileRecord(db.Model):
    """Metadata record mapping an uploaded file to its owner and storage key."""

    __tablename__ = "files"
    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="ck_files_size_nonnegative"),
        CheckConstraint("storage_backend IN ('local', 's3')", name="ck_files_backend"),
        CheckConstraint(
            "department IN ('IT', 'CSE', 'ECE', 'EE', 'ME', 'CE', 'Other')",
            name="ck_files_department",
        ),
        CheckConstraint(
            "semester IN ('Sem1', 'Sem2', 'Sem3', 'Sem4', 'Sem5', 'Sem6', 'Sem7', 'Sem8')",
            name="ck_files_semester",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    storage_key = db.Column(db.String(512), unique=True, nullable=False)
    original_filename = db.Column(db.String(120), nullable=False)
    department = db.Column(db.String(16), nullable=False, index=True)
    semester = db.Column(db.String(8), nullable=False, index=True)
    extension = db.Column(db.String(10), nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False)
    storage_backend = db.Column(db.String(16), nullable=False)
    is_deleting = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    owner = db.relationship("User", back_populates="files")


class AuditLog(db.Model):
    """Security and administrative event log."""

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    actor_username = db.Column(db.String(64), nullable=True)
    action = db.Column(db.String(32), nullable=False, index=True)
    target_key = db.Column(db.String(512), nullable=True)
    target_label = db.Column(db.String(120), nullable=True)
    result = db.Column(db.String(24), nullable=False, default="info", index=True)
    detail = db.Column(db.String(255), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    user = db.relationship("User", back_populates="audit_logs")


def migrate_sqlite_schema() -> list[str]:
    """Safely apply additive schema upgrades for pre-Phase-4/5/6 SQLite databases."""
    applied: list[str] = []
    inspector = inspect(db.engine)
    existing_tables = set(inspector.get_table_names())

    if "users" in existing_tables:
        user_cols = {col["name"] for col in inspector.get_columns("users")}
        user_migrations = [
            (
                "session_version",
                "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1",
            ),
            (
                "failed_login_count",
                "ALTER TABLE users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "locked_until",
                "ALTER TABLE users ADD COLUMN locked_until DATETIME",
            ),
        ]
        for col_name, ddl in user_migrations:
            if col_name not in user_cols:
                db.session.execute(text(ddl))
                applied.append(f"users.{col_name}")

    if "files" in existing_tables:
        file_cols = {col["name"] for col in inspector.get_columns("files")}
        if "is_deleting" not in file_cols:
            db.session.execute(
                text("ALTER TABLE files ADD COLUMN is_deleting BOOLEAN NOT NULL DEFAULT 0")
            )
            applied.append("files.is_deleting")

    if "audit_logs" in existing_tables:
        audit_cols = {col["name"] for col in inspector.get_columns("audit_logs")}
        audit_migrations = [
            ("actor_username", "ALTER TABLE audit_logs ADD COLUMN actor_username VARCHAR(64)"),
            ("target_label", "ALTER TABLE audit_logs ADD COLUMN target_label VARCHAR(120)"),
            (
                "result",
                "ALTER TABLE audit_logs ADD COLUMN result VARCHAR(24) NOT NULL DEFAULT 'info'",
            ),
        ]
        for col_name, ddl in audit_migrations:
            if col_name not in audit_cols:
                db.session.execute(text(ddl))
                applied.append(f"audit_logs.{col_name}")

    if applied:
        db.session.commit()

    db.create_all()
    if "user_sessions" not in existing_tables:
        applied.append("table:user_sessions")
    if "upload_reservations" not in existing_tables:
        applied.append("table:upload_reservations")
    return applied
