# CloudVault V2.0 — Multi-User Academic Cloud Storage System

CloudVault is a security-hardened Python/Flask academic cloud file storage system built for organizing study notes by **Department** (`IT`, `CSE`, `ECE`, `EE`, `ME`, `CE`, `Other`) and **Semester** (`Sem1`–`Sem8`). It supports dual storage backends—**Local Disk** for offline development and **Amazon S3** (`boto3[crt]`) for durable cloud object storage—combined with multi-user isolation, role-based access control (RBAC), atomic quota reservations, and full audit logging.

> [!IMPORTANT]
> **Deployment Status — Live V1 vs. Unreleased V2.0 (`feature/auth-v2`):**
> - **Currently Live on EC2 (V1):** https://stencil-undivided-mullets.ngrok-free.dev/ — Running **CloudVault V1** on Amazon EC2 (`Python 3.12`, **Gunicorn**, **systemd**), backed by **Amazon S3** via a least-privilege IAM role and gated behind an **Ngrok HTTPS tunnel with HTTP Basic Authentication**.
> - **Unreleased Development Branch (V2.0):** Everything on **`feature/auth-v2`** (multi-user accounts, SQLite metadata, per-user file isolation, atomic quotas, and the admin dashboard) is **verified locally and prepared for release, and has NOT yet been deployed to EC2 or merged into `main`**.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Problem Statement](#problem-statement)
- [CloudVault V2.0 Features](#cloudvault-v20-features)
- [Dashboard Previews](#dashboard-previews)
- [Technology Stack](#technology-stack)
- [System Architecture](#system-architecture)
- [Database Architecture](#database-architecture)
- [Authentication & Authorization Workflow](#authentication--authorization-workflow)
- [Atomic Quota Reservation Mechanism](#atomic-quota-reservation-mechanism)
- [AWS S3, EC2 & IAM Integration](#aws-s3-ec2--iam-integration)
- [Local Installation & CLI Setup](#local-installation--cli-setup)
- [Verification & Testing Results](#verification--testing-results)
- [Security & Architecture Limitations](#security--architecture-limitations)
- [Deployment & Release Documentation](#deployment--release-documentation)

---

## Project Overview

CloudVault V2.0 upgrades the single-namespace V1 prototype into a multi-tenant academic storage platform while staying lightweight enough to deploy cleanly on a single EC2 instance without paid external databases or caches.

Each uploaded file receives a server-controlled UUID4 storage key isolated to the authenticated owner:

```text
notes/users/<user_id>/<Department>/Sem<1-8>/<32-hex-UUID>_<sanitized_filename>
```

Legacy V1 keys (`notes/<Department>/Sem<1-8>/<32-hex-UUID>_<filename>`) remain isolated under administrator-only `/legacy/*` endpoints, and a non-destructive dry-run planner (`scripts/migrate_v1_s3_to_v2.py`) prepares safe key mappings without copying or deleting live S3 objects.

---

## Problem Statement

Shared classroom drives and unmanaged prototype buckets break down quickly in multi-student environments:

1. **No user isolation:** In V1, all Basic-Auth users shared a single namespace and could view or delete each other's uploads.
2. **Race-prone quota checks:** Concurrent uploads can bypass non-atomic size checks and exhaust cloud storage or AWS Free Tier limits.
3. **Orphaned cloud objects:** Network timeouts or worker crashes between S3 upload and metadata commit leave unbilled orphan objects or permanently locked quotas.
4. **Privilege & session gaps:** Long-lived cookies without server-side revocation allow suspended accounts or old tokens to remain active.

CloudVault V2.0 resolves these gaps using SQLite `BEGIN IMMEDIATE` transactions, persistent `UploadReservation` state tracking, server-side `UserSession` revocation, active-admin re-verification inside critical transactions, and magic-byte upload validation.

---

## CloudVault V2.0 Features

### Student Portal
- **Controlled Account Registration & Login:** Optional invite-code gating (`REGISTRATION_INVITE_CODE`) and config toggle (`REGISTRATION_ENABLED`), Werkzeug salted password hashing, and forced `"student"` role on self-registration.
- **User-Isolated Storage:** Students only view, search, download, and delete their own `files` rows (`notes/users/<user_id>/...`); file-ID tampering (`GET /download/<id>`, `POST /delete/<id>`) is blocked and logged.
- **Real-Time Quota Breakdown:** Displays committed usage, active/pending reserved bytes, remaining available quota, and file count (`50 MiB` / `100` files defaults).
- **Validated Academic Uploads:** Client and server checks enforce `.txt`, `.pdf`, `.png`, `.jpg`, `.jpeg` allowlists, `5 MiB` max request size, zero-byte rejection, magic-byte/UTF-8 signature verification, and NUL-byte `.txt` blocking.
- **Responsive Light/Dark SaaS UI:** Drag-and-drop upload dropzone with `XMLHttpRequest` progress bar, live search, department/semester filters, 6-option sorting, table/grid view switcher, accessible delete confirmation modal, and toast alerts.

### Administrator Control Plane (`/admin/`)
- **Defense-in-Depth RBAC & Reauthentication:** Every admin mutation requires `@admin_required`, recent password reauthentication (`POST /reauth`), strict session-based CSRF tokens, rate limiting (`ADMIN_RATE_LIMIT`), and an in-transaction `_verify_actor_is_active_admin` check inside `BEGIN IMMEDIATE`.
- **User & Session Management:** Paginated search/filtering across accounts, instant suspension/reactivation (immediately revoking active `UserSession` rows and bumping `session_version`), and concurrent-safe protection against suspending or demoting the last active admin.
- **Atomic Quota Governance:** Admins can raise or lower user quotas (`quota_bytes`) under `BEGIN IMMEDIATE`, strictly preventing reductions below `committed + reserved` usage.
- **Student Privacy Preserved:** Administrators manage quotas, status, roles, reconciliation, and audit logs without automatic access to private student file contents.
- **Read-Only Reconciliation & Guarded Recovery:** Detects stale reservations, orphan objects, and missing objects; `recover_reservation` blocks unexpired or in-flight uploads (`409`) and only releases `RESERVED` bytes after verifying storage absence or object cleanup.
- **Audit Logging:** Records authentication, file actions, quota rejections, access denials, and admin mutations without storing secrets, passwords, session IDs, or presigned URLs.

---

## Dashboard Previews

*Screenshots captured locally against isolated temporary SQLite and local disk storage using demonstration accounts (`Local disk` badge reflects local verification mode).*

### Student Dashboard — Desktop (`1440x900`) & Mobile (`375x812`)

| Desktop View | Mobile View |
|---|---|
| ![Student Dashboard Desktop](docs/screenshots/student-dashboard-desktop.png) | ![Student Dashboard Mobile](docs/screenshots/student-dashboard-mobile.png) |

### Administrator Console — Desktop (`1440x900`) & Mobile (`375x812`)

| Desktop View | Mobile View |
|---|---|
| ![Admin Dashboard Desktop](docs/screenshots/admin-dashboard-desktop.png) | ![Admin Dashboard Mobile](docs/screenshots/admin-dashboard-mobile.png) |

---

## Technology Stack

| Layer | Technology | Version / Notes |
|---|---|---|
| **Runtime** | Python `3.12` (EC2 Amazon Linux 2023) / `3.13` (Dev) | `Deprecated==3.0.1` requires `Python >=3.12` |
| **Web Framework** | `Flask==3.1.3`, `Jinja2==3.1.6`, `Werkzeug==3.1.9` | Routing, Jinja2 autoescaping, salted password hashing, `ProxyFix` |
| **Auth & Security** | `Flask-Login==0.6.3`, `Flask-WTF==1.3.0`, `Flask-Limiter==3.12` | Session management, strict CSRF protection, IP/account rate limiting |
| **Database** | `Flask-SQLAlchemy==3.1.1`, `SQLAlchemy==2.1.10`, SQLite WAL | `NullPool`, `PRAGMA foreign_keys=ON`, `BEGIN IMMEDIATE` transactions |
| **Cloud Storage** | `boto3==1.45.8`, `botocore==1.45.8`, `awscrt==0.38.3` | Regional S3 SigV4 presigned URLs (`60s` TTL) + CRT support |
| **Frontend** | HTML5, CSS3, Vanilla JS | Responsive layout, Light/Dark themes, modal & XHR progress |
| **EC2 Serving (Prod)** | `Gunicorn` (`1` worker, `gthread`, `4` threads) + `systemd` | Installed separately on Linux EC2 alongside `requirements-lock.txt` |

---

## System Architecture

```mermaid
flowchart LR
    Browser["Student / Admin Browser"]
    Edge["Ngrok Edge Tunnel (TLS + HTTP Basic Auth)"]

    subgraph EC2["Amazon EC2 Instance (Python 3.12, Localhost Only)"]
        Proxy["TrustedProxyMiddleware (Strict ProxyFix Allowlist)"]
        Flask["Flask App (Gunicorn 1 Worker, gthread 4 Threads)"]
        Auth["auth.py & admin.py (RBAC, Reauth, Rate Limiter, CSRF)"]
        SQLite["SQLite WAL DB (BEGIN IMMEDIATE, Users, Files, Reservations, AuditLogs)"]
        Storage["storage.py (Validation, In-Flight Lock, Local or S3)"]
        IMDS["EC2 IAM Instance Role (IMDSv2 Temporary Creds)"]
        LocalFS["Local Disk (uploads/)"]
    end

    S3["Private Amazon S3 Bucket (notes/users/... & legacy notes/)"]

    Browser -->|"HTTPS Request"| Edge
    Edge -->|"Localhost 127.0.0.1:5000"| Proxy
    Proxy --> Flask
    Flask --> Auth
    Auth --> SQLite
    Flask --> Storage
    Storage -->|"S3_BUCKET unset"| LocalFS
    Storage -->|"S3_BUCKET set (SigV4)"| S3
    IMDS -.->|"Short-Lived Credentials"| Storage
    S3 -.->|"60s Presigned GetObject URL"| Browser
```

---

## Database Architecture

CloudVault V2.0 stores structured state in SQLite (`WAL` mode + `foreign_keys=ON` + `NullPool`) across five tables defined in [models.py](models.py):

```mermaid
erDiagram
    USERS ||--o{ FILES : owns
    USERS ||--o{ UPLOAD_RESERVATIONS : reserves
    USERS ||--o{ USER_SESSIONS : holds
    USERS ||--o{ AUDIT_LOGS : triggers

    USERS {
        int id PK
        string username UK
        string email UK
        string password_hash
        string role
        string department
        int storage_quota_bytes
        bool is_active
        int session_version
        int failed_login_count
        datetime locked_until
    }
    FILES {
        int id PK
        int user_id FK
        string storage_key UK
        string original_filename
        string department
        string semester
        string extension
        int size_bytes
        string storage_backend
        bool is_deleting
    }
    UPLOAD_RESERVATIONS {
        string id PK
        int user_id FK
        string storage_key UK
        int size_bytes
        string status
        datetime expires_at
        datetime finalized_at
        datetime released_at
    }
    USER_SESSIONS {
        string id PK
        int user_id FK
        int session_version
        datetime issued_at
        datetime last_seen_at
        datetime expires_at
        bool revoked
    }
    AUDIT_LOGS {
        int id PK
        int user_id FK
        string actor_username
        string action
        string target_key
        string target_label
        string result
        string detail
    }
```

---

## Authentication & Authorization Workflow

1. **Registration (`POST /register`):** Validates username regex, email, department, password length (`>= 8`), optional invite code (`hmac.compare_digest`), and `REGISTRATION_ENABLED`. Always assigns `role="student"`.
2. **Login (`POST /login`):** Applies IP + account rate limits (`AUTH_RATE_LIMIT`, `AUTH_ACCOUNT_RATE_LIMIT`), verifies password hash with generic errors, increments `failed_login_count` (`ACCOUNT_LOCKOUT_SECONDS` lockout after `MAX_FAILED_LOGINS`), creates a `UserSession` row (`secrets.token_urlsafe(24)`), and binds `_sid`, `_sv`, `_auth_issued_at`, `_auth_last_seen`, and `_reauth_at` in the signed session cookie.
3. **Request Enforcement (`enforce_session_security`):** Every authenticated request checks `UserSession` existence, `revoked == False`, `session_version` match, `user.is_active`, idle timeout (`SESSION_IDLE_TIMEOUT_SECONDS`), and absolute timeout (`SESSION_ABSOLUTE_TIMEOUT_SECONDS`). Suspending a user or rotating their password/role immediately invalidates all prior cookies.
4. **Admin Defense-in-Depth (`admin.py`):** Admin mutations enforce `@login_required`, `@admin_required`, `@recent_reauth_required` (`POST /reauth`), strict CSRF validation, rate limiting, and in-transaction `_verify_actor_is_active_admin` inside `BEGIN IMMEDIATE` so concurrent admin demotion/suspension returns `403` before commit.

---

## Atomic Quota Reservation Mechanism

To eliminate concurrent over-quota races without holding SQLite write locks across slow disk or S3 transfers, uploads follow a 3-phase protocol:

1. **Phase 1 — Atomic Reserve (`_reserve_upload_slot`):** Under `BEGIN IMMEDIATE` (with bounded retries `SQLITE_LOCK_RETRIES`), sums `FileRecord.size_bytes + active UploadReservation.size_bytes` (`RESERVED`, `CLEANUP_PENDING`) against the user's quota, file-count limit (`MAX_FILES_PER_USER`), and global cap (`GLOBAL_MAX_STORAGE_BYTES`), then inserts `UploadReservation(status="RESERVED")` and commits immediately.
2. **Phase 2 — Lock-Free Storage Write (`track_active_upload`):** Writes file bytes outside DB transactions while holding `res_id` in `ACTIVE_RESERVATION_IDS` so recovery cannot treat an active upload as abandoned.
3. **Phase 3 — Exactly-Once Finalize or Verified Cleanup:**
   - **On success:** `finalize_upload_reservation` inserts `FileRecord`, marks the reservation `FINALIZED`, and logs `UPLOAD` inside `BEGIN IMMEDIATE`.
   - **On storage or DB failure:** `_release_or_mark_cleanup` calls `verify_absent_or_delete_user_file`. Only if absence/cleanup is confirmed does it transition to `RELEASED`; if storage cleanup is ambiguous (e.g., transient S3 error), it sets `CLEANUP_PENDING` so quota stays held safely until admin recovery confirms cleanup.
4. **Idempotent Deletion (`POST /delete/<id>`):** Claims `FileRecord.is_deleting = True` under `BEGIN IMMEDIATE`, deletes the storage object outside the lock, then deletes the DB row (reverting `is_deleting = False` if storage deletion fails).

---

## AWS S3, EC2 & IAM Integration

- **Storage Key Compatibility:** Both V1 keys (`notes/<Dept>/Sem<N>/...`) and V2 user-isolated keys (`notes/users/<user_id>/<Dept>/Sem<N>/...`) remain under `notes/`, preserving compatibility with [iam-policy.json](iam-policy.json):
  - `s3:ListBucket` conditioned on `s3:prefix == "notes/"`
  - `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject` scoped to `arn:aws:s3:::BUCKET_NAME/notes/*`
- **EC2 Process Model (`systemd` + `Gunicorn`):** Production must run **1 Gunicorn worker with `gthread` (`4` threads)** bound to `127.0.0.1:5000` (`--workers 1 --worker-class gthread --threads 4 --bind 127.0.0.1:5000 app:app`) because `Flask-Limiter` uses `memory://` and active upload leases (`ACTIVE_RESERVATION_IDS`) live in-process.
- **Python 3.12 / Amazon Linux 2023 Compatibility:** All `31` packages in [requirements-lock.txt](requirements-lock.txt) declare Python `3.12` compatibility (note `Deprecated==3.0.1` specifies `Requires-Python >=3.12`, matching Amazon Linux 2023's `Python 3.12` runtime). Because `gunicorn` is a Linux/POSIX package omitted from Windows dev environments, install `gunicorn` separately on EC2 after installing `requirements-lock.txt`.
- **Deployed Fail-Closed Guards ([config.py](config.py)):** When `CLOUDVAULT_ENV=production` or `S3_BUCKET` is set, startup raises `RuntimeError` if `SECRET_KEY` is missing, `< 32` characters, or low-entropy (`< 8` distinct chars), or if `S3_BUCKET` is configured without `AWS_REGION`.
- **Ngrok & Proxy Hardening:** Keep HTTP Basic Authentication active on the Ngrok edge when testing public demos. Set `TRUST_PROXY_HEADERS=true` and verify `TRUSTED_PROXY_IPS` only when running behind the local Ngrok agent; spoofed `X-Forwarded-*` headers from untrusted sources are stripped automatically.

---

## Local Installation & CLI Setup

### Windows PowerShell (Local Disk Mode)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade "pip>=26.3.1"
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt

# Initialize SQLite schema & create initial admin account
.\.venv\Scripts\python.exe -m flask --app app.py init-db
.\.venv\Scripts\python.exe -m flask --app app.py create-admin --username admin --email admin@example.com

# Run local server at http://127.0.0.1:5000
.\.venv\Scripts\python.exe app.py
```

### Linux / Amazon Linux 2023 (Python 3.12)

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade "pip>=26.3.1"
.venv/bin/python -m pip install -r requirements-lock.txt gunicorn

# Useful operational CLI commands
.venv/bin/flask --app app.py generate-secret
.venv/bin/flask --app app.py init-db
.venv/bin/flask --app app.py migrate-db
.venv/bin/flask --app app.py backup-db
.venv/bin/flask --app app.py reconcile-storage
```

---

## Verification & Testing Results

All verification checks below ran against isolated temporary SQLite databases and local storage (with AWS S3 calls mocked where applicable). **Live AWS S3 and EC2 resources were not modified.**

| Verification Suite | Checks Passed | Result | Coverage |
|---|---|---|---|
| `py_compile` (`15` files) | 1 | Passed | Syntax across all source, CLI, migration, and test modules |
| [test_db_v2.py](test_db_v2.py) | 7 | Passed | Schema init, WAL/FK pragmas, constraints, admin CLI, backup/restore, cookie security |
| [test_demo.py](test_demo.py) | 1 | Passed | Authenticated student & legacy-admin upload/search/download/delete regression |
| [test_auth_v2.py](test_auth_v2.py) | 7 | Passed | Registration, invite gate, login, CSRF (forms + AJAX), open-redirect defense, logout, rate limits |
| [test_session_v2.py](test_session_v2.py) | 9 | Passed | Idle/absolute expiry, cookie replay rejection, suspension/password rotation revocation, ProxyFix/Host defense, migrations |
| [test_storage_v2.py](test_storage_v2.py) | 7 | Passed | User A/B isolation, tampering block, magic-byte/5 MiB validation, mocked S3 presigned URLs, dry-run migration |
| [test_quota_concurrency_v2.py](test_quota_concurrency_v2.py) | 8 | Passed | `5x24` (`120` concurrent uploads) max `500/500B`, `20`-user global cap `600/600B`, idempotent delete, bounded retries |
| [test_admin_v2.py](test_admin_v2.py) | 8 | Passed | Admin RBAC, `/reauth`, suspension, concurrent last-admin protection, atomic quotas, guarded recovery, XSS escaping |
| [test_security_audit_v2.py](test_security_audit_v2.py) | 9 | Passed | In-transaction concurrent admin revocation (`403`), `/admin/` throttling, config fail-closed checks, CSPRNG keys, crash/service-restart recovery |
| Live Browser QA (`Chrome`) | 8 | Passed | Registration, login, desktop (`1440x900`) & mobile (`375x812`) layouts, upload/download/delete modal, logout, admin suspend/quota |
| `pip-audit` + `pip check` + Secret Scan | 3 | Passed | `0` known CVEs (`pip>=26.3.1` + `requirements-lock.txt`), `0` broken deps, `0` secret matches across working tree & `git log --all -p` |
| **Live AWS S3 / EC2 Integration** | **0** | **Skipped (1)** | Intentionally mocked/isolated; live V1 EC2 deployment untouched |
| **Totals** | **68** | **0 Failed / 1 Skipped** | Verified locally prior to Phase 9 release approval |

---

## Security & Architecture Limitations

1. **V2 Not Yet Deployed:** Production EC2 currently serves CloudVault V1; live S3/EC2 deployment, SQLite directory provisioning, and admin migration cutover occur only after release approval.
2. **Single-Worker Process Model:** Rate limiting (`memory://`) and active upload lease locks (`ACTIVE_RESERVATION_IDS`) require single-process `gthread` Gunicorn execution (`--workers 1 --threads 4`). Horizontal scaling across multiple instances or worker processes would require Redis-backed rate limiting and distributed lease storage.
3. **SQLite Concurrency Ceiling:** Serialization via `BEGIN IMMEDIATE` guarantees strict correctness for academic workloads, while high multi-campus write concurrency would warrant migrating to PostgreSQL.
4. **Magic-Byte Inspection Only:** CloudVault enforces extension allowlists, `5 MiB` request limits, and file-signature validation, without full antivirus/ClamAV scanning inside Flask.

---

## Deployment & Release Documentation

- [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md) — Production environment variables, pre-deployment gates, database backup/migration commands, rollback procedure, and AWS Free-Tier cost controls.
- [RELEASE_NOTES.md](RELEASE_NOTES.md) — Summary of CloudVault V2.0 features, breaking changes from V1, security hardening, and upgrade notes.
- [requirements-lock.txt](requirements-lock.txt) — Exact `pip-audit`-clean pinned Python dependency versions.
