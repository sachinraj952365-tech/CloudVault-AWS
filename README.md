# CloudVault — Smart Academic Cloud Storage

CloudVault is a Flask-based academic file storage dashboard that organizes study notes by **Department** (`IT`, `CSE`, `ECE`, `EE`, `ME`, `CE`, `Other`) and **Semester** (`Sem1`–`Sem8`). It runs seamlessly in **Local Disk** mode for offline development and switches automatically to **AWS S3** mode when configured, using Boto3 with AWS Common Runtime (`boto3[crt]`) support.

> Independent student learning project. Never commit AWS credentials, `.env` files, or private uploaded content.

---

## Features

- **Dual Storage Modes:** Automatically switches between local disk (`uploads/`) and Amazon S3 (`S3_BUCKET`) with a live status badge in the top bar.
- **Department & Semester Organization:** Stores every file under a structured key format: `notes/<Department>/Sem<1-8>/<32-hex-UUID>_<filename>`.
- **Duplicate-Safe Uploads:** Prepends a `uuid4().hex` prefix to each uploaded object so identically named files never overwrite one another while preserving original display and download filenames.
- **Modern SaaS Dashboard UI:**
  - Deep navy, crisp white, and AWS-inspired orange palette with **Light & Dark Mode** persistence.
  - Dynamic KPI cards (**Total Files**, **Total Storage Used**, **PDF Files**, **Image Files**) and a sidebar storage breakdown widget calculated from actual stored objects.
  - Drag-and-drop upload zone, browse picker, selected file & image thumbnail preview, real `XMLHttpRequest` upload progress bar, and inline validation.
  - Search bar (`/?q=...` + live filtering), Department & Semester filters, multi-field sorting, **Table / Grid** layout toggle, accessible delete confirmation modal, and toast notifications.
- **Secure S3 Downloads:** Generates regional SigV4 S3 presigned `GetObject` URLs valid for **60 seconds** with `Content-Disposition: attachment`.
- **Built-in Protections:** Session CSRF token on all `POST` endpoints, `werkzeug.utils.secure_filename`, extension allowlist (`.txt`, `.pdf`, `.png`, `.jpg`, `.jpeg`), strict regex key validation, and a `5 MiB` maximum request size.

---

## Technology Stack

| Layer | Technology |
|---|---|
| **Backend** | Python 3.11–3.13, Flask `>=3.1,<4` |
| **Cloud SDK** | `boto3[crt]>=1.35,<2` (with `botocore[crt]` / `awscrt`) |
| **Frontend** | HTML5, Jinja2, CSS3 (`static/style.css`), Vanilla JS (`static/script.js`) |
| **Testing** | Flask `test_client()` (`test_demo.py`) |

---

## Architecture

```text
Browser UI (templates/index.html + static/style.css + static/script.js)
        │
        ▼
Flask App (app.py)
  ├─ GET  /               → List & search files, render dashboard + CSRF token
  ├─ POST /upload         → Validate CSRF, extension, size (≤5 MiB), sanitize filename
  ├─ GET  /download/<key> → Stream local file OR 302 redirect to 60s S3 presigned URL
  └─ POST /delete/<key>   → Validate CSRF & key format, delete from disk or S3
        │
        ▼
Storage Layer (storage.py)
  ├─ S3_BUCKET unset → Local disk under uploads/notes/<Dept>/Sem<1-8>/<uuid>_<name>
  └─ S3_BUCKET set   → Regional AWS S3 client (https://s3.<region>.amazonaws.com, SigV4)
```

---

## Setup Instructions (Windows PowerShell)

### 1. Local Storage Mode (No AWS Required)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Run automated local test suite (uses temporary directory, never calls AWS)
.\.venv\Scripts\python.exe test_demo.py

# 3. Start the Flask application locally
.\.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** in your browser. Verify the badge reads **Local disk**.

---

### 2. Optional AWS S3 Mode

#### Prerequisites
1. Create a private Amazon S3 general-purpose bucket with **Block all public access** enabled and default **SSE-S3** encryption.
2. Configure least-privilege permissions using [iam-policy.json](iam-policy.json) (replace both `BUCKET_NAME` placeholders and attach it as an **identity/role policy**—do not paste it as a bucket policy).

#### Authenticate & Run
Using AWS CLI v2 browser sign-in (`aws login`) or IAM Identity Center (`aws configure sso`) with a named profile (e.g., `cloudvault`):

```powershell
# Authenticate (creates short-lived temporary STS credentials; no static keys on disk)
aws login --profile cloudvault

# Set environment variables for the current terminal session
$env:AWS_PROFILE = "cloudvault"
$env:AWS_REGION  = "ap-south-1"
$env:S3_BUCKET   = "<your-s3-bucket-name>"

# Start CloudVault in S3 mode
.\.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** and confirm the top-bar badge displays **AWS S3**. To return to local mode:

```powershell
Remove-Item Env:S3_BUCKET
.\.venv\Scripts\python.exe app.py
```

*(Note: Files stored locally do not automatically migrate to S3, and vice versa.)*

---

## Security Notes & Current Limitations

- **Single-User Demo:** No user login, multi-tenant isolation, or role-based access control inside the web app. Designed for localhost demo use (`127.0.0.1`)—do not expose Flask's development server directly to the internet.
- **Upload Validation:** Enforces filename sanitization (`secure_filename`), extension allowlist (`.txt`, `.pdf`, `.png`, `.jpg`, `.jpeg`), and a `5 MiB` `MAX_CONTENT_LENGTH` cap. No deep MIME-type inspection or malware scanning is included.
- **In-Memory CSRF Token:** Generated per server process via `secrets.token_hex(32)` in `app.py` (refreshing the page after a server restart issues the current token).
- **AWS Least Privilege:** Temporary STS sessions (`aws login` / SSO) avoid storing static IAM access keys in `~/.aws/credentials`, but ensure the assumed role uses a scoped policy like [iam-policy.json](iam-policy.json) rather than broad administrative roles before sharing or deploying.
- **No Automated Cloud Cleanup:** Test objects created manually in S3 persist until deleted through the UI or AWS CLI.
