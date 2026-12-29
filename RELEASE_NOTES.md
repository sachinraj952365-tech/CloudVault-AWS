# CloudVault V2.0 Release Notes (Unreleased — `feature/auth-v2`)

> **Release Status:** Prepared for GitHub commit/PR review on `feature/auth-v2`. **Not yet merged to `main` or deployed to the live V1 EC2 instance.**

---

## Highlights

CloudVault V2.0 transforms the single-user V1 academic storage demo into a secure, multi-user SaaS platform with per-user file isolation, SQLite atomic quota enforcement, server-side session revocation, and an administrative control plane.

### New Features
- **Multi-User Authentication & RBAC ([auth.py](auth.py)):** User registration (`REGISTRATION_ENABLED` & `REGISTRATION_INVITE_CODE` controls), login/logout (`POST`-only logout), Werkzeug password hashing, SQLite-backed failed login lockouts, rate limiting, and `"student"` / `"admin"` roles.
- **User-Isolated Storage ([storage.py](storage.py), [app.py](app.py)):** Server-generated storage keys (`notes/users/<user_id>/<Department>/Sem<1-8>/<uuid>_<filename>`), integer DB `FileRecord` routes, strict backend ownership enforcement, magic-byte/UTF-8 content verification, and short-lived S3 presigned URLs after authorization checks.
- **Atomic Storage Quotas & Crash Recovery ([models.py](models.py), [app.py](app.py)):** Short `BEGIN IMMEDIATE` quota/file-count/global-cap transactions (`UploadReservation`), lock-free storage/S3 transfers tracked via `ACTIVE_RESERVATION_IDS`, idempotent claim-based file deletion, `CLEANUP_PENDING` safety on ambiguous cleanup failures, and dry-run `reconcile-storage`.
- **Session & Transport Hardening ([config.py](config.py), [app.py](app.py)):** Idle (`30m`) & absolute (`8h`) session timeouts, `UserSession` + `session_version` instant revocation on suspension/password rotation/role change, CSPRNG `SECRET_KEY` generator (`generate-secret`), strict fail-closed production config validation, security response headers (`CSP`, `HSTS`, `X-Frame-Options`, `no-store`), and allowlisted `TrustedProxyMiddleware`.
- **Administrator Console ([admin.py](admin.py), [templates/admin.html](templates/admin.html)):** Paginated user & audit-log management, recent password reauthentication (`/reauth`), in-transaction active-admin verification, atomic quota editing, concurrent-safe last-active-admin protection, and guarded stale-reservation recovery.
- **Operations & Reproducibility ([DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md), [requirements-lock.txt](requirements-lock.txt), [scripts/migrate_v1_s3_to_v2.py](scripts/migrate_v1_s3_to_v2.py)):** SQLite WAL backup/restore/migrate CLI commands, dry-run V1→V2 S3 migration planner, dependency lockfile audited with `pip-audit` (`0` known CVEs), and sanitized desktop/mobile screenshots.

### Bug Fixes Included from Phase 8 & Browser QA
- Fixed concurrent admin privilege revocation race inside `BEGIN IMMEDIATE` administrative mutations (`403` abort + audit log).
- Added `ADMIN_RATE_LIMIT` (`30 per minute`) throttling on `/admin/` and reservation recovery endpoints.
- Fixed `DOMContentLoaded` `ReferenceError` in [static/script.js](static/script.js), CSS `#gridContainer[hidden]` override, and mobile header/search-form overflow in [static/style.css](static/style.css).
- Fixed Chromium regex `/v` character-class escape on the registration username pattern in [templates/register.html](templates/register.html).

### Upgrade & Breaking Notes vs. V1
- Anonymous shared dashboard access (`GET /`) now requires signing in via `/login` (`302` redirect).
- V1 shared storage paths (`notes/<Dept>/Sem<N>/...`) remain preserved under admin-only `/legacy/*` endpoints until explicitly migrated using [scripts/migrate_v1_s3_to_v2.py](scripts/migrate_v1_s3_to_v2.py).
- Production EC2 deployments must initialize persistent storage (`CLOUDVAULT_DATA_DIR`, `CLOUDVAULT_BACKUP_DIR`), configure a CSPRNG `SECRET_KEY`, and run **Gunicorn with `--workers 1 --worker-class gthread --threads 4`**.
