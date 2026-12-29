import time
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import func
from sqlalchemy.exc import SQLAlchemyError

import storage
from auth import limiter
from models import (
    ACTIVE_RESERVATION_STATES,
    AuditLog,
    FileRecord,
    UploadReservation,
    User,
    as_utc,
    db,
    run_atomic_sqlite_tx,
)

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def _has_recent_reauth() -> bool:
    window = int(current_app.config.get("ADMIN_REAUTH_WINDOW_SECONDS", 600))
    reauth_at = session.get("_reauth_at")
    if reauth_at is None:
        return False
    return (int(time.time()) - int(reauth_at)) <= window


def _verify_actor_is_active_admin(actor_id: int, actor_name: str, target_label: str):
    """Re-verify active admin role inside BEGIN IMMEDIATE to block concurrent privilege changes."""
    actor = db.session.get(User, actor_id)
    if actor is None or not actor.is_active or actor.role != "admin":
        db.session.add(
            AuditLog(
                user_id=actor_id if actor is not None else None,
                actor_username=actor_name,
                action="ADMIN_ACCESS_DENIED",
                target_label=target_label,
                result="denied",
                detail="Admin privileges revoked concurrently before transaction commit",
            )
        )
        return ("Administrator privileges are no longer active.", 403), None
    return None


def admin_required(view):
    """Enforce server-side active administrator role on every admin route."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return current_app.login_manager.unauthorized()
        if not current_user.is_active or current_user.role != "admin":
            db.session.add(
                AuditLog(
                    user_id=current_user.id,
                    actor_username=current_user.username,
                    action="ADMIN_ACCESS_DENIED",
                    target_label=request.path,
                    result="denied",
                    detail=f"Non-admin {request.method} {request.path} blocked",
                )
            )
            db.session.commit()
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def recent_reauth_required(view):
    """Require recent password reauthentication before sensitive administrative mutations."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not _has_recent_reauth():
            db.session.add(
                AuditLog(
                    user_id=current_user.id,
                    actor_username=current_user.username,
                    action="ADMIN_REAUTH_REQUIRED",
                    target_label=request.path,
                    result="denied",
                    detail=f"Expired reauth window on {request.path}",
                )
            )
            db.session.commit()
            abort(403, "Recent password reauthentication required for administrative actions.")
        return view(*args, **kwargs)

    return wrapped


def build_reconciliation_report() -> dict:
    """Inspect DB and storage read-only to report stale reservations, orphans, and missing objects."""
    now = datetime.now(timezone.utc)
    active_res = (
        UploadReservation.query.filter(UploadReservation.status.in_(ACTIVE_RESERVATION_STATES))
        .order_by(UploadReservation.created_at.asc())
        .all()
    )
    user_map = {
        u.id: u.username
        for u in User.query.filter(User.id.in_({r.user_id for r in active_res})).all()
    } if active_res else {}

    stale = [
        {
            "id": r.id,
            "user_id": r.user_id,
            "username": user_map.get(r.user_id, str(r.user_id)),
            "status": r.status,
            "storage_key": r.storage_key,
            "size_bytes": r.size_bytes,
            "expires_at": as_utc(r.expires_at),
            "in_flight": storage.is_upload_in_flight(r.id),
        }
        for r in active_res
        if r.status == "CLEANUP_PENDING" or as_utc(r.expires_at) <= now
    ]

    all_records = FileRecord.query.all()
    db_keys = {rec.storage_key for rec in all_records}
    active_res_keys = {r.storage_key for r in active_res}
    storage_map = dict(storage.user_entries())

    orphans = [
        {"storage_key": key, "size_bytes": size}
        for key, size in sorted(storage_map.items())
        if key not in db_keys and key not in active_res_keys
    ]
    missing = [
        {"file_id": rec.id, "user_id": rec.user_id, "storage_key": rec.storage_key}
        for rec in all_records
        if rec.storage_key not in storage_map
    ]
    return {
        "stale_reservations": stale,
        "orphan_objects": orphans,
        "missing_objects": missing,
    }


def _safe_int_param(name: str, default: int, minimum: int = 1) -> int:
    try:
        val = int(request.args.get(name, default))
        return max(minimum, val)
    except (TypeError, ValueError):
        return default


@admin_bp.get("/")
@login_required
@admin_required
@limiter.limit(lambda: current_app.config["ADMIN_RATE_LIMIT"], methods=["GET"])
def dashboard():
    total_users = db.session.query(func.count(User.id)).scalar() or 0
    active_users = db.session.query(func.count(User.id)).filter(User.is_active.is_(True)).scalar() or 0
    suspended_users = total_users - active_users
    total_files = db.session.query(func.count(FileRecord.id)).scalar() or 0
    used_storage = int(db.session.query(func.coalesce(func.sum(FileRecord.size_bytes), 0)).scalar() or 0)
    reserved_storage = int(
        db.session.query(func.coalesce(func.sum(UploadReservation.size_bytes), 0))
        .filter(UploadReservation.status.in_(ACTIVE_RESERVATION_STATES))
        .scalar()
        or 0
    )
    global_cap = int(current_app.config["GLOBAL_MAX_STORAGE_BYTES"])
    available_storage = max(0, global_cap - used_storage - reserved_storage)

    # Paginated User Management query
    user_q = (request.args.get("user_q") or "").strip()
    user_role = (request.args.get("user_role") or "ALL").strip()
    user_status = (request.args.get("user_status") or "ALL").strip()
    user_page = _safe_int_param("user_page", 1)

    users_query = User.query
    if user_q:
        like_pat = f"%{user_q}%"
        users_query = users_query.filter(
            User.username.ilike(like_pat) | User.email.ilike(like_pat)
        )
    if user_role in ("student", "admin"):
        users_query = users_query.filter(User.role == user_role)
    if user_status == "active":
        users_query = users_query.filter(User.is_active.is_(True))
    elif user_status == "suspended":
        users_query = users_query.filter(User.is_active.is_(False))

    users_pagination = users_query.order_by(User.id.asc()).paginate(
        page=user_page, per_page=10, error_out=False
    )

    page_user_ids = [u.id for u in users_pagination.items]
    usage_rows = {}
    if page_user_ids:
        for uid, total_sz, cnt in (
            db.session.query(
                FileRecord.user_id,
                func.coalesce(func.sum(FileRecord.size_bytes), 0),
                func.count(FileRecord.id),
            )
            .filter(FileRecord.user_id.in_(page_user_ids))
            .group_by(FileRecord.user_id)
            .all()
        ):
            usage_rows[uid] = {"used": int(total_sz or 0), "files": int(cnt or 0)}

        for uid, res_sz in (
            db.session.query(
                UploadReservation.user_id,
                func.coalesce(func.sum(UploadReservation.size_bytes), 0),
            )
            .filter(
                UploadReservation.user_id.in_(page_user_ids),
                UploadReservation.status.in_(ACTIVE_RESERVATION_STATES),
            )
            .group_by(UploadReservation.user_id)
            .all()
        ):
            entry = usage_rows.setdefault(uid, {"used": 0, "files": 0})
            entry["reserved"] = int(res_sz or 0)

    # Paginated Audit Log query
    audit_action = (request.args.get("audit_action") or "ALL").strip()
    audit_result = (request.args.get("audit_result") or "ALL").strip()
    audit_page = _safe_int_param("audit_page", 1)

    logs_query = AuditLog.query
    if audit_action and audit_action != "ALL":
        logs_query = logs_query.filter(AuditLog.action == audit_action)
    if audit_result and audit_result != "ALL":
        logs_query = logs_query.filter(AuditLog.result == audit_result)

    logs_pagination = logs_query.order_by(AuditLog.id.desc()).paginate(
        page=audit_page, per_page=15, error_out=False
    )

    distinct_actions = [
        row[0]
        for row in db.session.query(AuditLog.action).distinct().order_by(AuditLog.action.asc()).all()
    ]

    reconciliation = build_reconciliation_report()

    return render_template(
        "admin.html",
        stats={
            "total_users": total_users,
            "active_users": active_users,
            "suspended_users": suspended_users,
            "total_files": total_files,
            "used_storage": used_storage,
            "reserved_storage": reserved_storage,
            "available_storage": available_storage,
            "global_cap": global_cap,
        },
        users_pagination=users_pagination,
        usage_rows=usage_rows,
        user_q=user_q,
        user_role=user_role,
        user_status=user_status,
        logs_pagination=logs_pagination,
        audit_action=audit_action,
        audit_result=audit_result,
        distinct_actions=distinct_actions,
        reconciliation=reconciliation,
        reauth_valid=_has_recent_reauth(),
        mode="AWS S3" if storage.bucket else "Local disk",
    )


@admin_bp.post("/users/<int:user_id>/toggle-status")
@login_required
@admin_required
@recent_reauth_required
def toggle_user_status(user_id: int):
    retries = int(current_app.config.get("SQLITE_LOCK_RETRIES", 10))
    actor_id = int(current_user.id)
    actor_name = current_user.username

    def _tx():
        actor_err = _verify_actor_is_active_admin(actor_id, actor_name, f"user:{user_id}")
        if actor_err is not None:
            return actor_err

        target = db.session.get(User, user_id)
        if target is None:
            return ("User not found.", 404), None

        if target.is_active:
            if target.id == actor_id:
                db.session.add(
                    AuditLog(
                        user_id=actor_id,
                        actor_username=actor_name,
                        action="ADMIN_GUARD_BLOCKED",
                        target_label=target.username,
                        result="blocked",
                        detail="Blocked self-suspension attempt",
                    )
                )
                return ("Cannot suspend your own active admin account.", 400), None

            if target.role == "admin":
                active_admins = (
                    db.session.query(func.count(User.id))
                    .filter(User.role == "admin", User.is_active.is_(True))
                    .scalar()
                    or 0
                )
                if active_admins <= 1:
                    db.session.add(
                        AuditLog(
                            user_id=actor_id,
                            actor_username=actor_name,
                            action="ADMIN_GUARD_BLOCKED",
                            target_label=target.username,
                            result="blocked",
                            detail="Blocked suspension of last active administrator",
                        )
                    )
                    return ("Cannot suspend the last active administrator.", 409), None

            target.suspend()
            db.session.add(
                AuditLog(
                    user_id=actor_id,
                    actor_username=actor_name,
                    action="USER_SUSPENDED",
                    target_label=target.username,
                    result="success",
                    detail=f"Suspended user '{target.username}' (id={target.id}) and revoked sessions",
                )
            )
            return None, f"Suspended '{target.username}' and revoked active sessions."

        target.is_active = True
        target.failed_login_count = 0
        target.locked_until = None
        db.session.add(
            AuditLog(
                user_id=actor_id,
                actor_username=actor_name,
                action="USER_REACTIVATED",
                target_label=target.username,
                result="success",
                detail=f"Reactivated user '{target.username}' (id={target.id})",
            )
        )
        return None, f"Reactivated '{target.username}'."

    err_resp, msg = run_atomic_sqlite_tx(_tx, max_retries=retries)
    if err_resp is not None:
        return err_resp
    flash(msg, "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.post("/users/<int:user_id>/role")
@login_required
@admin_required
@recent_reauth_required
def update_user_role(user_id: int):
    new_role = (request.form.get("role") or "").strip().lower()
    if new_role not in ("student", "admin"):
        abort(400, "Role must be 'student' or 'admin'.")

    retries = int(current_app.config.get("SQLITE_LOCK_RETRIES", 10))
    actor_id = int(current_user.id)
    actor_name = current_user.username

    def _tx():
        actor_err = _verify_actor_is_active_admin(actor_id, actor_name, f"user:{user_id}")
        if actor_err is not None:
            return actor_err

        target = db.session.get(User, user_id)
        if target is None:
            return ("User not found.", 404), None

        old_role = target.role
        if old_role == new_role:
            return None, f"'{target.username}' already has role '{new_role}'."

        if old_role == "admin" and new_role == "student" and target.is_active:
            active_admins = (
                db.session.query(func.count(User.id))
                .filter(User.role == "admin", User.is_active.is_(True))
                .scalar()
                or 0
            )
            if active_admins <= 1:
                db.session.add(
                    AuditLog(
                        user_id=actor_id,
                        actor_username=actor_name,
                        action="ADMIN_GUARD_BLOCKED",
                        target_label=target.username,
                        result="blocked",
                        detail="Blocked demotion of last active administrator",
                    )
                )
                return ("Cannot demote the last active administrator.", 409), None

        target.role = new_role
        target.revoke_all_sessions()
        db.session.add(
            AuditLog(
                user_id=actor_id,
                actor_username=actor_name,
                action="ROLE_UPDATED",
                target_label=target.username,
                result="success",
                detail=f"Changed role for '{target.username}' from {old_role} to {new_role}",
            )
        )
        return None, f"Updated role for '{target.username}' to '{new_role}'."

    err_resp, msg = run_atomic_sqlite_tx(_tx, max_retries=retries)
    if err_resp is not None:
        return err_resp
    flash(msg, "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.post("/users/<int:user_id>/quota")
@login_required
@admin_required
@recent_reauth_required
def update_user_quota(user_id: int):
    raw_bytes = request.form.get("quota_bytes")
    raw_mb = request.form.get("quota_mb")
    try:
        if raw_bytes is not None and str(raw_bytes).strip() != "":
            new_quota = int(str(raw_bytes).strip())
        elif raw_mb is not None and str(raw_mb).strip() != "":
            new_quota = int(float(str(raw_mb).strip()) * 1024 * 1024)
        else:
            return ("Quota value is required.", 400)
    except ValueError:
        return ("Invalid numeric quota value.", 400)

    global_cap = int(current_app.config["GLOBAL_MAX_STORAGE_BYTES"])
    if new_quota <= 0 or new_quota > global_cap:
        return (f"Quota must be between 1 byte and {global_cap} bytes.", 400)

    retries = int(current_app.config.get("SQLITE_LOCK_RETRIES", 10))
    actor_id = int(current_user.id)
    actor_name = current_user.username

    def _tx():
        actor_err = _verify_actor_is_active_admin(actor_id, actor_name, f"user:{user_id}")
        if actor_err is not None:
            return actor_err

        target = db.session.get(User, user_id)
        if target is None:
            return ("User not found.", 404), None

        used = (
            db.session.query(func.coalesce(func.sum(FileRecord.size_bytes), 0))
            .filter(FileRecord.user_id == target.id)
            .scalar()
            or 0
        )
        reserved = (
            db.session.query(func.coalesce(func.sum(UploadReservation.size_bytes), 0))
            .filter(
                UploadReservation.user_id == target.id,
                UploadReservation.status.in_(ACTIVE_RESERVATION_STATES),
            )
            .scalar()
            or 0
        )
        min_required = int(used) + int(reserved)
        if new_quota < min_required:
            db.session.add(
                AuditLog(
                    user_id=actor_id,
                    actor_username=actor_name,
                    action="QUOTA_UPDATE_REJECTED",
                    target_label=target.username,
                    result="blocked",
                    detail=f"Requested {new_quota}B below committed+reserved {min_required}B",
                )
            )
            return (
                f"Cannot reduce quota below committed plus reserved usage ({min_required} bytes).",
                409,
            ), None

        old_quota = int(target.storage_quota_bytes)
        target.storage_quota_bytes = new_quota
        db.session.add(
            AuditLog(
                user_id=actor_id,
                actor_username=actor_name,
                action="QUOTA_UPDATED",
                target_label=target.username,
                result="success",
                detail=f"Quota updated from {old_quota}B to {new_quota}B",
            )
        )
        return None, f"Updated storage quota for '{target.username}'."

    err_resp, msg = run_atomic_sqlite_tx(_tx, max_retries=retries)
    if err_resp is not None:
        return err_resp
    flash(msg, "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.post("/reservations/<res_id>/recover")
@login_required
@admin_required
@recent_reauth_required
@limiter.limit(lambda: current_app.config["ADMIN_RATE_LIMIT"], methods=["POST"])
def recover_reservation(res_id: str):
    """Guarded, idempotent recovery: never release on age alone or while upload is in flight."""
    retries = int(current_app.config.get("SQLITE_LOCK_RETRIES", 10))
    actor_id = int(current_user.id)
    actor_name = current_user.username
    now = datetime.now(timezone.utc)

    # Step 1: Read state & check in-flight/lease before touching storage
    res = db.session.get(UploadReservation, res_id)
    if res is None:
        abort(404)

    if res.status in ("RELEASED", "FINALIZED"):
        flash(f"Reservation {res_id} is already {res.status.lower()}.", "info")
        return redirect(url_for("admin.dashboard"))

    if storage.is_upload_in_flight(res_id):
        return ("Upload is currently in flight; cannot recover reservation.", 409)

    if res.status == "RESERVED" and as_utc(res.expires_at) > now:
        return (
            "Reservation lease has not expired and may still be in flight.",
            409,
        )

    # Step 2: Verify storage absence or delete outside DB write lock (never release on age alone)
    cleaned = storage.verify_absent_or_delete_user_file(res.storage_key, res.user_id)
    if not cleaned:
        def _mark_pending_tx():
            rec = db.session.get(UploadReservation, res_id)
            if rec is not None and rec.status in ACTIVE_RESERVATION_STATES:
                rec.status = "CLEANUP_PENDING"
                rec.error_detail = f"Recovery verification failed by {actor_name}"
            db.session.add(
                AuditLog(
                    user_id=actor_id,
                    actor_username=actor_name,
                    action="RESERVATION_RECOVERY_FAILED",
                    target_key=res.storage_key,
                    target_label=res_id,
                    result="failed",
                    detail="Storage absence could not be confirmed; reservation retained",
                )
            )

        run_atomic_sqlite_tx(_mark_pending_tx, max_retries=retries)
        return ("Could not confirm storage cleanup or absence; reservation kept held.", 502)

    # Step 3: Atomically transition to RELEASED exactly once under BEGIN IMMEDIATE
    def _release_tx():
        if _verify_actor_is_active_admin(actor_id, actor_name, res_id) is not None:
            return "FORBIDDEN"
        rec = db.session.get(UploadReservation, res_id)
        if rec is None:
            return "NOT_FOUND"
        if rec.status in ("RELEASED", "FINALIZED"):
            return "ALREADY_RESOLVED"
        if storage.is_upload_in_flight(res_id):
            return "IN_FLIGHT"
        rec.status = "RELEASED"
        rec.released_at = datetime.now(timezone.utc)
        rec.error_detail = f"Recovered by admin {actor_name}"
        db.session.add(
            AuditLog(
                user_id=actor_id,
                actor_username=actor_name,
                action="RESERVATION_RECOVERED",
                target_key=rec.storage_key,
                target_label=res_id,
                result="success",
                detail=f"Verified absence and released {rec.size_bytes}B reservation",
            )
        )
        return "RELEASED"

    try:
        outcome = run_atomic_sqlite_tx(_release_tx, max_retries=retries)
    except SQLAlchemyError:
        return ("Database error while releasing reservation.", 500)

    if outcome == "FORBIDDEN":
        return ("Administrator privileges are no longer active.", 403)
    if outcome == "IN_FLIGHT":
        return ("Upload became active; recovery aborted.", 409)
    if outcome == "ALREADY_RESOLVED":
        flash(f"Reservation {res_id} was already resolved.", "info")
    else:
        flash(f"Verified storage cleanup and released reservation {res_id}.", "success")
    return redirect(url_for("admin.dashboard"))
