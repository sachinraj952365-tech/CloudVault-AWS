import os
import secrets
from datetime import timedelta
from pathlib import Path

from sqlalchemy.pool import NullPool

BASE_DIR = Path(__file__).parent
DATA_DIR = Path(os.getenv("CLOUDVAULT_DATA_DIR", BASE_DIR / "data"))
DEFAULT_DB_PATH = DATA_DIR / "cloudvault.db"


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _build_db_uri() -> str:
    explicit_uri = os.getenv("DATABASE_URL")
    if explicit_uri:
        return explicit_uri
    explicit_path = os.getenv("CLOUDVAULT_DB_PATH")
    db_path = Path(explicit_path) if explicit_path else DEFAULT_DB_PATH
    return f"sqlite:///{db_path.resolve().as_posix()}"


def _parse_csv(raw: str | None, default: list[str]) -> list[str]:
    if not raw:
        return default
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or default


def generate_secret_key() -> str:
    """Generate a 256-bit cryptographically secure random production SECRET_KEY."""
    return secrets.token_hex(32)


def resolve_secret_key(is_deployed: bool) -> tuple[str, bool]:
    """Require a strong persistent SECRET_KEY in deployed/S3 mode; allow ephemeral in local dev."""
    raw = os.getenv("SECRET_KEY", "").strip()
    if is_deployed:
        if len(raw) < 32 or len(set(raw)) < 8:
            raise RuntimeError(
                "SECRET_KEY environment variable (>= 32 characters, high entropy) is required in deployed/S3 mode."
            )
        if os.getenv("S3_BUCKET") and not os.getenv("AWS_REGION", "").strip():
            raise RuntimeError(
                "AWS_REGION environment variable is required when S3_BUCKET is configured."
            )
        return raw, False
    if raw:
        return raw, False
    return secrets.token_hex(32), True


_CLOUDVAULT_ENV = os.getenv("CLOUDVAULT_ENV", "").strip().lower()
_IS_DEPLOYED = bool(os.getenv("S3_BUCKET")) or _CLOUDVAULT_ENV == "production"
_SECRET_KEY, _SECRET_KEY_IS_EPHEMERAL = resolve_secret_key(_IS_DEPLOYED)
_IDLE_TIMEOUT = int(os.getenv("SESSION_IDLE_TIMEOUT_SECONDS", str(30 * 60)))
_ABS_TIMEOUT = int(os.getenv("SESSION_ABSOLUTE_TIMEOUT_SECONDS", str(8 * 60 * 60)))
_COOKIE_SECURE = _env_flag("SESSION_COOKIE_SECURE", default=_IS_DEPLOYED)


class Config:
    """Base application configuration for CloudVault V2.0."""

    CLOUDVAULT_ENV = _CLOUDVAULT_ENV
    IS_DEPLOYED = _IS_DEPLOYED
    SECRET_KEY = _SECRET_KEY
    SECRET_KEY_IS_EPHEMERAL = _SECRET_KEY_IS_EPHEMERAL

    SQLALCHEMY_DATABASE_URI = _build_db_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = (
        {
            "poolclass": NullPool,
            "connect_args": {"timeout": 15, "check_same_thread": False},
        }
        if SQLALCHEMY_DATABASE_URI.startswith("sqlite:")
        else {}
    )

    # Request and upload limits
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024
    TRUSTED_HOSTS = _parse_csv(os.getenv("CLOUDVAULT_TRUSTED_HOSTS"), ["127.0.0.1", "localhost"])
    ALLOWED_EXTENSIONS = (".txt", ".pdf", ".png", ".jpg", ".jpeg")

    # Reverse proxy handling (disabled by default; enable explicitly behind verified Ngrok/proxy)
    TRUST_PROXY_HEADERS = _env_flag("TRUST_PROXY_HEADERS", default=False)
    TRUSTED_PROXY_IPS = set(_parse_csv(os.getenv("TRUSTED_PROXY_IPS"), ["127.0.0.1", "::1"]))
    PROXY_FIX_X_FOR = int(os.getenv("PROXY_FIX_X_FOR", "1"))
    PROXY_FIX_X_PROTO = int(os.getenv("PROXY_FIX_X_PROTO", "1"))

    # Session expiration and cookie security
    SESSION_IDLE_TIMEOUT_SECONDS = _IDLE_TIMEOUT
    SESSION_ABSOLUTE_TIMEOUT_SECONDS = _ABS_TIMEOUT
    ADMIN_REAUTH_WINDOW_SECONDS = int(os.getenv("ADMIN_REAUTH_WINDOW_SECONDS", str(10 * 60)))
    PERMANENT_SESSION_LIFETIME = timedelta(seconds=_IDLE_TIMEOUT)
    SESSION_REFRESH_EACH_REQUEST = False
    SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "cloudvault_session")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _COOKIE_SECURE
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = _COOKIE_SECURE
    WTF_CSRF_SSL_STRICT = _env_flag("WTF_CSRF_SSL_STRICT", default=True)

    # Quotas, abuse limits, and controlled demo registration
    DEFAULT_USER_QUOTA_BYTES = int(os.getenv("DEFAULT_USER_QUOTA_BYTES", str(50 * 1024 * 1024)))
    MAX_FILES_PER_USER = int(os.getenv("MAX_FILES_PER_USER", "100"))
    GLOBAL_MAX_STORAGE_BYTES = int(os.getenv("GLOBAL_MAX_STORAGE_BYTES", str(5 * 1024 * 1024 * 1024)))
    RESERVATION_TTL_SECONDS = int(os.getenv("RESERVATION_TTL_SECONDS", "300"))
    SQLITE_LOCK_RETRIES = int(os.getenv("SQLITE_LOCK_RETRIES", "10"))
    REGISTRATION_ENABLED = _env_flag("REGISTRATION_ENABLED", default=True)
    REGISTRATION_INVITE_CODE = os.getenv("REGISTRATION_INVITE_CODE", "")

    # Rate limiting and persistent SQLite account lockout
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    AUTH_RATE_LIMIT = os.getenv("AUTH_RATE_LIMIT", "10 per minute")
    AUTH_ACCOUNT_RATE_LIMIT = os.getenv("AUTH_ACCOUNT_RATE_LIMIT", "5 per minute")
    REGISTER_RATE_LIMIT = os.getenv("REGISTER_RATE_LIMIT", "5 per hour")
    UPLOAD_RATE_LIMIT = os.getenv("UPLOAD_RATE_LIMIT", "30 per minute")
    ADMIN_RATE_LIMIT = os.getenv("ADMIN_RATE_LIMIT", "30 per minute")
    MAX_FAILED_LOGINS = int(os.getenv("MAX_FAILED_LOGINS", "5"))
    ACCOUNT_LOCKOUT_SECONDS = int(os.getenv("ACCOUNT_LOCKOUT_SECONDS", str(15 * 60)))

    # Backup location
    BACKUP_DIR = Path(os.getenv("CLOUDVAULT_BACKUP_DIR", BASE_DIR / "backups"))
