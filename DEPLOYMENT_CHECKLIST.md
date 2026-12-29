# CloudVault V2.0 Deployment, Rollback & AWS Cost-Control Checklist

> **Note:** Do not commit `.env*` files, private keys, database files, or credentials. Use IAM instance roles on EC2 rather than static AWS access keys.

---

## 1. Secure Deployment Configuration (`EC2 + systemd + Ngrok HTTPS`)

Create an environment file outside the Git working directory (for example `/etc/cloudvault/cloudvault.env`, `chmod 600`) with placeholders replaced at deploy time:

```ini
# Runtime mode & secrets
CLOUDVAULT_ENV=production
SECRET_KEY=<64-hex-char-cryptographically-random-secret>

# Persistent SQLite & backup paths outside ephemeral temp folders
CLOUDVAULT_DATA_DIR=/var/lib/cloudvault/data
CLOUDVAULT_BACKUP_DIR=/var/lib/cloudvault/backups

# Amazon S3 (IAM role provides credentials; never store AWS keys in env)
S3_BUCKET=<your-private-s3-bucket-name>
AWS_REGION=<your-aws-region>

# Reverse proxy & Host validation
CLOUDVAULT_TRUSTED_HOSTS=127.0.0.1,localhost,<your-ngrok-domain>
TRUST_PROXY_HEADERS=true
TRUSTED_PROXY_IPS=127.0.0.1,::1
PROXY_FIX_X_FOR=1
PROXY_FIX_X_PROTO=1

# Cookie, CSRF & Session Timeouts
SESSION_COOKIE_SECURE=true
WTF_CSRF_SSL_STRICT=true
SESSION_IDLE_TIMEOUT_SECONDS=1800
SESSION_ABSOLUTE_TIMEOUT_SECONDS=28800
ADMIN_REAUTH_WINDOW_SECONDS=600

# Controlled public demo registration & quotas
REGISTRATION_ENABLED=true
REGISTRATION_INVITE_CODE=<strong-invite-code>
DEFAULT_USER_QUOTA_BYTES=52428800
MAX_FILES_PER_USER=100
GLOBAL_MAX_STORAGE_BYTES=5368709120
RESERVATION_TTL_SECONDS=300
SQLITE_LOCK_RETRIES=10

# Rate limiting & account lockout (Gunicorn MUST run 1 worker with gthread)
AUTH_RATE_LIMIT=10 per minute
AUTH_ACCOUNT_RATE_LIMIT=5 per minute
REGISTER_RATE_LIMIT=5 per hour
UPLOAD_RATE_LIMIT=30 per minute
ADMIN_RATE_LIMIT=30 per minute
MAX_FAILED_LOGINS=5
ACCOUNT_LOCKOUT_SECONDS=900
```

### Mandatory Process Model (`memory://` limiter & SQLite safety)
Because `RATELIMIT_STORAGE_URI` defaults to `memory://` and active upload leases are tracked in-process (`ACTIVE_RESERVATION_IDS`), Gunicorn **must** run as a single worker process with threads:

```bash
ExecStart=/path/to/.venv/bin/gunicorn --workers 1 --worker-class gthread --threads 4 --bind 127.0.0.1:5000 app:app
```

### Pre-Deployment Verification Steps
1. **Reproducible Dependencies & Vulnerability Gate (Python 3.12 / Amazon Linux 2023):**
   All `31` locked packages in `requirements-lock.txt` support **Python 3.12** (`Deprecated==3.0.1` requires `Python >=3.12`, matching Amazon Linux 2023). Upgrade `pip` (`>=26.3.1`), install the audited lockfile, and install `gunicorn` separately on Linux EC2 hosts (omitted from the lockfile so Windows local development remains supported):
   ```bash
   python3.12 -m pip install --upgrade "pip>=26.3.1"
   python3.12 -m pip install -r requirements-lock.txt gunicorn
   python3.12 -m pip check
   python3.12 -m pip_audit -r requirements-lock.txt
   ```
2. **Generate CSPRNG Production `SECRET_KEY`:**
   Generate a fresh 256-bit cryptographically secure key using Python's `secrets` module (never reuse dev keys or low-entropy strings):
   ```bash
   flask --app app.py generate-secret
   ```
   Verify startup fails closed if `SECRET_KEY` is missing, `< 32` chars, or `< 8` distinct characters, or if `S3_BUCKET` is set without `AWS_REGION`.
3. **Database Initialization & Admin Account Creation:**
   ```bash
   flask --app app.py init-db
   flask --app app.py migrate-db
   flask --app app.py create-admin --username <admin> --email <admin-email>
   ```
4. **Dry-Run Storage Reconciliation & Post-Restart Safety:**
   Run read-only reconciliation before opening traffic and after any unclean process restart:
   ```bash
   flask --app app.py reconcile-storage
   ```
   Unexpired reservations (`expires_at > now`) stay protected (`409`); expired orphaned reservations from crashed workers can only be released through Admin guarded recovery after verifying storage absence/removal.
5. Confirm Ngrok HTTPS tunnel retains Basic Authentication in front of `127.0.0.1:5000` for public demo protection.
6. Verify response headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store...`).

---

## 2. Database Migration & Backup Procedure

All V2.0 SQLite migrations (`models.migrate_sqlite_schema`) are **additive** (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN` with safe defaults) and automatically create a timestamped pre-migration backup in `CLOUDVAULT_BACKUP_DIR`.

1. **Before deploying an upgrade:**
   ```bash
   sudo systemctl stop cloudvault
   flask --app app.py backup-db
   flask --app app.py migrate-db
   ```
2. Verify row counts (`users`, `file_records`, `upload_reservations`, `user_sessions`, `audit_logs`) and run `flask --app app.py reconcile-storage`.
3. Start the service: `sudo systemctl start cloudvault`.

---

## 3. Rollback Checklist

If an upgrade introduces an issue after deployment:

1. **Stop application traffic immediately:**
   ```bash
   sudo systemctl stop cloudvault
   ```
2. **Preserve post-incident evidence:**
   Copy the current SQLite file (`CLOUDVAULT_DATA_DIR/cloudvault.db` plus any `-wal`/`-shm` files) before restoring.
3. **Restore the pre-deployment SQLite backup:**
   ```bash
   flask --app app.py restore-db --source /var/lib/cloudvault/backups/<cloudvault_backup>.db
   ```
4. **Revert application code and pinned dependencies:**
   - Check out the previous stable tag/branch (`main` for V1 or prior V2 tag) and run `python -m pip install -r requirements-lock.txt` if rolling back package changes.
   - **Data safety:** Legacy V1 S3 keys (`notes/<dept>/Sem<1-8>/...`) are untouched by V2 deployments; V2 user-isolated keys (`notes/users/<user_id>/...`) remain intact in S3 under `notes/` and do not collide with V1 paths.
5. **Restart Gunicorn & verify health:**
   ```bash
   sudo systemctl start cloudvault
   sudo systemctl status cloudvault
   flask --app app.py reconcile-storage
   ```
   Confirm login, CSRF protection, and read/download access on existing objects before re-enabling general access.

---

## 4. AWS Cost-Control & Free-Tier Guardrails Checklist

- [ ] **No new paid AWS services provisioned:** Uses only existing single EC2 instance + existing single S3 bucket (no RDS, ElastiCache, NAT Gateway, ALB, or CloudFront).
- [ ] **Global & per-user storage caps configured:** `GLOBAL_MAX_STORAGE_BYTES` (default 5 GiB) and `DEFAULT_USER_QUOTA_BYTES` (default 50 MiB) enforced atomically under `BEGIN IMMEDIATE` reservations.
- [ ] **Per-file and per-user object count limits:** `MAX_CONTENT_LENGTH=5 MiB` and `MAX_FILES_PER_USER=100` limit S3 PUT/GET volume and object sprawl.
- [ ] **Rate limiting active on costly routes:**
  - `REGISTER_RATE_LIMIT=5 per hour`
  - `UPLOAD_RATE_LIMIT=30 per minute`
  - `ADMIN_RATE_LIMIT=30 per minute` (protects `/admin/` `ListObjectsV2` reconciliation calls)
- [ ] **Controlled registration enabled:** Keep `REGISTRATION_INVITE_CODE` set (or `REGISTRATION_ENABLED=false`) on public demo URLs to prevent unbounded bot signups.
- [ ] **Least-privilege IAM policy maintained (`iam-policy.json`):** Bucket actions restricted strictly to `s3:ListBucket` (`s3:prefix: notes/`), `s3:PutObject`, `s3:GetObject`, and `s3:DeleteObject` on `arn:aws:s3:::BUCKET_NAME/notes/*`.
- [ ] **Presigned URLs strictly gated:** Generated only after authenticated backend ownership verification; short-lived URLs are never written to `AuditLog`.
- [ ] **Reservation orphan recovery safety:** Failed uploads release reservations only after `verify_absent_or_delete_user_file` confirms S3 object absence; unfinished leases stay `RESERVED` / `CLEANUP_PENDING` so S3 storage is accounted against quota until verified cleaned.
