import contextlib
import io
import os
import re
import threading
from pathlib import Path
from uuid import uuid4

from werkzeug.utils import secure_filename

ACTIVE_RESERVATION_IDS: set[str] = set()
ACTIVE_RESERVATION_LOCK = threading.Lock()


@contextlib.contextmanager
def track_active_upload(res_id: str):
    """Track an in-flight storage write so recovery cannot release an active upload."""
    with ACTIVE_RESERVATION_LOCK:
        ACTIVE_RESERVATION_IDS.add(res_id)
    try:
        yield
    finally:
        with ACTIVE_RESERVATION_LOCK:
            ACTIVE_RESERVATION_IDS.discard(res_id)


def is_upload_in_flight(res_id: str) -> bool:
    """Return True if an upload thread is currently executing storage I/O for res_id."""
    with ACTIVE_RESERVATION_LOCK:
        return res_id in ACTIVE_RESERVATION_IDS

root = Path(__file__).parent / "uploads"
bucket = os.getenv("S3_BUCKET")
departments = ["IT", "CSE", "ECE", "EE", "ME", "CE", "Other"]

# Legacy V1 shared key format (admin-only until migration)
pattern = re.compile(
    r"notes/(" + "|".join(departments) + r")/Sem[1-8]/[a-f0-9]{32}_[a-zA-Z0-9_.-]{1,120}"
)
# Phase 5 user-isolated key format (kept under notes/ for IAM policy compatibility)
user_pattern = re.compile(
    r"notes/users/[1-9][0-9]*/("
    + "|".join(departments)
    + r")/Sem[1-8]/[a-f0-9]{32}_[a-zA-Z0-9_.-]{1,120}"
)

if bucket:
    import boto3
    from botocore.config import Config

    region = os.environ["AWS_REGION"]
    s3 = boto3.client(
        "s3",
        region_name=region,
        endpoint_url=f"https://s3.{region}.amazonaws.com",
        config=Config(signature_version="s3v4"),
    )
else:
    s3 = None
    root.mkdir(exist_ok=True)


class UploadValidationError(ValueError):
    """Raised when an uploaded file fails extension, size, or content checks."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def validate_upload_file(
    raw_filename: str,
    stream,
    max_bytes: int,
    allowed_extensions: tuple[str, ...],
) -> tuple[str, str, bytes]:
    """Sanitize filename and verify extension, size (<= 5 MiB), and magic bytes/content."""
    name = secure_filename(raw_filename or "")
    if not name or len(name) > 120:
        raise UploadValidationError("Invalid or overly long filename.", 400)

    ext = Path(name).suffix.lower()
    if ext not in allowed_extensions:
        raise UploadValidationError("Choose a TXT, PDF, PNG or JPG file.", 400)

    data = stream.read(max_bytes + 1)
    if len(data) == 0:
        raise UploadValidationError("Uploaded file cannot be empty.", 400)
    if len(data) > max_bytes:
        raise UploadValidationError("File exceeds the 5 MiB upload limit.", 413)

    if ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise UploadValidationError("File content does not match a valid PDF document.", 400)
    elif ext == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise UploadValidationError("File content does not match a valid PNG image.", 400)
    elif ext in (".jpg", ".jpeg"):
        if not data.startswith(b"\xff\xd8\xff"):
            raise UploadValidationError("File content does not match a valid JPEG image.", 400)
    elif ext == ".txt":
        if b"\x00" in data:
            raise UploadValidationError("Text file contains invalid binary data.", 400)
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UploadValidationError("Text file must be valid UTF-8 text.", 400) from exc

    return name, ext, data


# --- V2 User-Isolated Storage Helpers ---

def check_user_key(key: str, user_id: int | None = None) -> None:
    if not user_pattern.fullmatch(key):
        raise ValueError("Invalid file or category")
    if user_id is not None and not key.startswith(f"notes/users/{int(user_id)}/"):
        raise ValueError("Storage key does not belong to current user")


def build_user_key(user_id: int, dept: str, sem: str, name: str) -> str:
    uid = int(user_id)
    if uid <= 0:
        raise ValueError("Invalid user ID")
    key = f"notes/users/{uid}/{dept}/Sem{sem}/{uuid4().hex}_{name}"
    check_user_key(key, uid)
    return key


def write_reserved_user_bytes(key: str, data: bytes, user_id: int | None = None) -> None:
    check_user_key(key, user_id)
    if bucket:
        s3.upload_fileobj(io.BytesIO(data), bucket, key)
    else:
        path = root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def upload_user_bytes(user_id: int, dept: str, sem: str, name: str, data: bytes) -> str:
    key = build_user_key(user_id, dept, sem, name)
    write_reserved_user_bytes(key, data, user_id=user_id)
    return key


def user_file_exists(key: str, user_id: int | None = None) -> bool:
    check_user_key(key, user_id)
    if bucket:
        if hasattr(s3, "head_object"):
            try:
                s3.head_object(Bucket=bucket, Key=key)
                return True
            except Exception as exc:
                code = getattr(getattr(exc, "response", None), "get", lambda *_: {})("Error", {}).get("Code")
                if str(code) in ("404", "NoSuchKey", "NotFound"):
                    return False
                raise
        return False
    return (root / key).is_file()


def verify_absent_or_delete_user_file(key: str, user_id: int | None = None) -> bool:
    """Delete storage object if present and verify absence; return False if cleanup failed."""
    check_user_key(key, user_id)
    try:
        if bucket:
            s3.delete_object(Bucket=bucket, Key=key)
            if hasattr(s3, "head_object"):
                return not user_file_exists(key, user_id)
            return True
        target = root / key
        target.unlink(missing_ok=True)
        return not target.exists()
    except Exception:
        return False


def user_entries():
    """Yield (key, size) for all V2 user-isolated objects in storage (read-only)."""
    if bucket:
        pages = s3.get_paginator("list_objects_v2")
        for page in pages.paginate(Bucket=bucket, Prefix="notes/users/"):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if user_pattern.fullmatch(key):
                    yield key, obj["Size"]
    else:
        users_root = root / "notes" / "users"
        if not users_root.exists():
            return
        for path in users_root.rglob("*"):
            if path.is_file():
                rel = path.relative_to(root).as_posix()
                if user_pattern.fullmatch(rel):
                    yield rel, path.stat().st_size


def download_user_file(key: str, download_name: str, user_id: int | None = None):
    check_user_key(key, user_id)
    if bucket:
        return s3.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": bucket,
                "Key": key,
                "ResponseContentDisposition": f'attachment; filename="{download_name}"',
            },
            ExpiresIn=60,
        )
    return root / key


def delete_user_file(key: str, user_id: int | None = None) -> None:
    check_user_key(key, user_id)
    if bucket:
        s3.delete_object(Bucket=bucket, Key=key)
    else:
        (root / key).unlink(missing_ok=True)


# --- Legacy V1 Admin-Only Storage Helpers ---

def check(key):
    if not pattern.fullmatch(key):
        raise ValueError("Invalid file or category")


def upload(dept, sem, name, stream):
    key = f"notes/{dept}/Sem{sem}/{uuid4().hex}_{name}"
    check(key)
    if bucket:
        s3.upload_fileobj(stream, bucket, key)
    else:
        path = root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(stream.read())
    return key


def entries():
    if bucket:
        pages = s3.get_paginator("list_objects_v2")
        for page in pages.paginate(Bucket=bucket, Prefix="notes/"):
            for obj in page.get("Contents", []):
                yield obj["Key"], obj["Size"]
    else:
        for path in root.rglob("*"):
            if path.is_file():
                yield path.relative_to(root).as_posix(), path.stat().st_size


def files(query):
    rows = []
    for key, size in entries():
        if pattern.fullmatch(key):
            _, department, semester, filename = key.split("/")
            name = filename[33:]
            if query.casefold() in f"{department} {semester} {name}".casefold():
                rows.append((key, department, semester, name, size))
    return sorted(rows, key=lambda row: row[1:4])


def download(key):
    check(key)
    if bucket:
        return s3.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": bucket,
                "Key": key,
                "ResponseContentDisposition": 'attachment; filename="' + key.split("/")[-1][33:] + '"',
            },
            ExpiresIn=60,
        )
    return root / key


def delete(key):
    check(key)
    if bucket:
        s3.delete_object(Bucket=bucket, Key=key)
    else:
        (root / key).unlink()
