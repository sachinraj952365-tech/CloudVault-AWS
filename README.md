# CloudVault — Smart Academic Cloud Storage

CloudVault is a Python/Flask academic file storage dashboard designed to organize student study notes by **Department** (`IT`, `CSE`, `ECE`, `EE`, `ME`, `CE`, `Other`) and **Semester** (`Sem1`–`Sem8`). It supports dual storage backends—**Local Disk** for offline development and **Amazon S3** (via `boto3[crt]`) for durable cloud object storage—through a clean, zero-configuration storage abstraction layer.

> **Live Demo & Access Notice:** CloudVault is deployed on **Amazon EC2** (`Python 3.12`, **Gunicorn** + **systemd**), backed by **Amazon S3** via a **least-privilege IAM role**, and served publicly over an **Ngrok HTTPS tunnel protected by HTTP Basic Authentication**.
>
> - **Live Demo URL:** https://stencil-undivided-mullets.ngrok-free.dev/
> - **Access:** Protected by Basic Auth (shared demo credentials are intentionally omitted from this repository; see [Password-Protected Demo Limitations](#password-protected-demo-limitations)).

---

## Table of Contents

- [Project Overview](#project-overview)
- [Problem Statement](#problem-statement)
- [Features](#features)
- [Technology Stack](#technology-stack)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Core Workflows (Upload / Download / Delete)](#core-workflows-upload--download--delete)
- [Local Setup](#local-setup)
- [AWS S3 Integration](#aws-s3-integration)
- [IAM Least-Privilege Role](#iam-least-privilege-role)
- [EC2 Deployment](#ec2-deployment)
- [Gunicorn Configuration (1 Worker, gthread, 4 Threads)](#gunicorn-configuration-1-worker-gthread-4-threads)
- [systemd Service Setup](#systemd-service-setup)
- [Ngrok HTTPS Tunnel & Basic Authentication](#ngrok-https-tunnel--basic-authentication)
- [Optional Private Access via SSH Tunnel](#optional-private-access-via-ssh-tunnel)
- [Password-Protected Demo Limitations](#password-protected-demo-limitations)
- [Testing Results](#testing-results)
- [Future Improvements](#future-improvements)

---

## Project Overview

CloudVault provides a modern SaaS-style web interface backed by a minimal, auditable Flask server (`app.py`) and storage module (`storage.py`). Every uploaded note is validated, sanitized, tagged with a 32-character hexadecimal UUID4 prefix, and stored under a deterministic hierarchy:

```text
notes/<Department>/Sem<1-8>/<32-hex-UUID>_<sanitized_filename>
```

When `S3_BUCKET` is unset, CloudVault persists objects under a local `uploads/` directory. When `S3_BUCKET` and `AWS_REGION` are configured, CloudVault transparently switches to Amazon S3 using regional SigV4 endpoints and generates short-lived (60-second) presigned download URLs.

---

## Problem Statement

Students frequently share and archive lecture notes, lab manuals, and reference PDFs across ad-hoc chat threads and unmanaged folders, resulting in:

- **Disorganized storage** without consistent department or semester categorization.
- **Filename collisions** where common names like `notes.pdf` or `assignment1.txt` overwrite earlier files.
- **Unsafe or overly complex sharing** when cloud buckets are accidentally made public or static AWS keys are embedded in application code.

CloudVault addresses these issues with structured `notes/<Dept>/Sem<N>/` key prefixes, collision-proof UUID naming, private S3 storage with temporary presigned URLs, and IAM role-based authentication.

---

## Features

- **Dual Storage Backends:** Automatic switching between **Local Disk** (`uploads/`) and **AWS S3** (`S3_BUCKET`) with a live status indicator badge in the top bar.
- **Academic Organization:** Organizes uploads across 7 departments (`IT`, `CSE`, `ECE`, `EE`, `ME`, `CE`, `Other`) and 8 semesters (`Sem1`–`Sem8`).
- **Duplicate-Safe Naming:** Prepends `uuid4().hex` + `_` to every file key so duplicate filenames never overwrite existing files while displaying and downloading the clean original filename (`filename[33:]`).
- **Modern SaaS Dashboard UI:**
  - Deep navy, crisp white, and AWS-inspired orange palette with **Light & Dark Mode** (`localStorage` persistence).
  - Dynamically calculated KPI cards (**Total Files**, **Total Storage Used**, **PDF Files**, **Image Files**) and a sidebar storage breakdown widget.
  - Drag-and-drop upload dropzone, file browser, image thumbnail/file preview, real `XMLHttpRequest` upload progress bar, and inline validation alerts.
  - Search bar (`/?q=...` backend query + live client-side filtering), Department & Semester filters, 6-option sorting, **Table / Grid** view toggle, accessible delete confirmation modal, and toast notifications.
- **Security & Input Guards:**
  - Process-level CSRF token validation on all `POST` routes (`secrets.token_hex(32)`).
  - `TRUSTED_HOSTS` locked to `["127.0.0.1", "localhost"]`.
  - `MAX_CONTENT_LENGTH` capped at `5 MiB`.
  - Filename sanitization (`werkzeug.utils.secure_filename`), extension allowlist (`.txt`, `.pdf`, `.png`, `.jpg`, `.jpeg`), and strict regex key validation (`storage.check()`).

---

## Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| **Web Framework** | Python 3.12 (EC2) / 3.11–3.13, Flask (`>=3.1,<4`) | HTTP routing, Jinja2 rendering, CSRF & request guards |
| **Cloud SDK** | `boto3[crt]>=1.35,<2` (`awscrt`) | S3 object upload/list/delete, presigned URLs, AWS CRT auth support |
| **WSGI Server** | Gunicorn (1 worker, `gthread`, 4 threads) | Production-ready concurrent serving on EC2 `127.0.0.1:5000` |
| **Process Manager** | `systemd` | Automatic startup on boot, restart-on-failure, environment injection on EC2 |
| **Frontend** | HTML5, Jinja2, CSS3, Vanilla JS | Responsive dashboard without heavy frontend frameworks |
| **Cloud Services** | Amazon S3, AWS IAM, Amazon EC2 | Private object storage, least-privilege IAM instance role, cloud compute host |
| **Tunnel & Auth** | Ngrok HTTPS Tunnel + HTTP Basic Auth | Public TLS-encrypted demo URL (`https://stencil-undivided-mullets.ngrok-free.dev/`) with edge Basic Auth gate |
| **Admin Transport** | OpenSSH Local Port Forwarding (optional) | Private administrative access (`127.0.0.1:8080` → `127.0.0.1:5000`) |

---

## Architecture

```mermaid
flowchart LR
    User["User Browser (HTTPS Client)"]
    Ngrok["Ngrok Edge Tunnel (TLS + HTTP Basic Auth Gate)"]

    subgraph EC2["Amazon EC2 Instance (Python 3.12, No Public Flask Port)"]
        NgrokAgent["Ngrok Agent (Forwards to 127.0.0.1:5000)"]
        Systemd["systemd Service (cloudvault.service, Auto-Start)"]
        Gunicorn["Gunicorn WSGI (1 Worker, gthread, 4 Threads, 127.0.0.1:5000)"]
        Flask["Flask App (app.py: CSRF, 5 MiB Limit, Trusted Hosts)"]
        Storage["Storage Layer (storage.py: Key Validation & Mode Switch)"]
        IMDS["EC2 IAM Instance Profile (Least-Privilege STS Creds)"]
        LocalDisk["Local Disk (uploads/)"]
    end

    S3["Private Amazon S3 Bucket (SSE-S3, Block Public Access)"]

    User -->|"https://stencil-undivided-mullets.ngrok-free.dev/"| Ngrok
    Ngrok -->|"Encrypted Tunnel (Auth Verified)"| NgrokAgent
    NgrokAgent -->|"Localhost HTTP"| Gunicorn
    Systemd -.->|"Manages Lifecycle"| Gunicorn
    Gunicorn --> Flask
    Flask --> Storage
    Storage -->|"S3_BUCKET unset"| LocalDisk
    Storage -->|"S3_BUCKET set (SigV4)"| S3
    IMDS -.->|"Temporary IAM Role Creds"| Storage
    S3 -.->|"60s Presigned GetObject URL"| User
```

---

## Project Structure

```text
CloudVault/
├── app.py                 # Flask routes, CSRF protection, TRUSTED_HOSTS, 5 MiB limit, extension validation
├── storage.py             # Dual-mode storage engine (Local disk or regional SigV4 AWS S3)
├── iam-policy.json        # Least-privilege IAM policy template scoped to notes/ prefix
├── requirements.txt       # Python dependencies (Flask, boto3[crt])
├── test_demo.py           # Automated local test suite using Flask test_client() and TemporaryDirectory
├── .gitignore             # Excludes uploads/, .venv/, __pycache__/, .env*, .aws/, *.pem
├── README.md              # Project documentation
├── templates/
│   └── index.html         # Jinja2 SaaS dashboard template
└── static/
    ├── style.css          # Responsive light/dark theme styles (Navy, White, AWS Orange)
    └── script.js          # Drag-and-drop XHR upload progress, filters, sorting, modal, toasts
```

---

## Core Workflows (Upload / Download / Delete)

### 1. Upload Workflow (`POST /upload`)
1. Client selects or drags a file (`.txt`, `.pdf`, `.png`, `.jpg`, `.jpeg`) and picks a **Department** and **Semester**.
2. JavaScript validates extension and size (`<= 5 MiB`) client-side and posts `FormData` (including CSRF `token`) via `XMLHttpRequest` to track real upload progress.
3. Flask `before_request` validates the CSRF `token` (`403` on mismatch) and `MAX_CONTENT_LENGTH` (`5 MiB`).
4. `app.py` sanitizes the filename with `secure_filename()` and verifies the allowed extension (`400` otherwise).
5. `storage.upload()` builds `notes/<dept>/Sem<sem>/<uuid4().hex>_<name>`, validates it against `storage.pattern` (`ValueError` → `400`), and writes either to `uploads/` (Local mode) or `s3.upload_fileobj()` (S3 mode).
6. Flask redirects (`302`) to `/`, refreshing the file list and KPI statistics.

### 2. Download Workflow (`GET /download/<path:key>`)
1. `storage.download(key)` validates `key` against `storage.pattern` (`400` on invalid path/key).
2. **Local Disk mode:** Flask streams the file directly using `send_file(..., as_attachment=True, download_name=target.name[33:])`, stripping the 33-character `<32-hex-uuid>_` prefix.
3. **AWS S3 mode:** `storage.py` generates a **60-second SigV4 presigned `get_object` URL** on the regional S3 endpoint (`https://s3.<region>.amazonaws.com`) with `ResponseContentDisposition` set to `attachment; filename="<original_name>"`, and Flask responds with `302` redirect to S3.

### 3. Delete Workflow (`POST /delete/<path:key>`)
1. Clicking **Delete** opens an accessible confirmation modal displaying the filename, department, and semester.
2. Confirming submits a `POST` request with the CSRF `token`.
3. `app.py` verifies CSRF (`403` on mismatch) and `storage.delete(key)` validates `key` via `storage.check(key)`.
4. Deletes the file from local disk (`Path.unlink()`) or S3 (`s3.delete_object()`), then redirects (`302`) to `/`.

---

## Local Setup

Use Python `3.11`–`3.13` to run CloudVault locally without an AWS account.

### Windows PowerShell

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Run automated local test suite (uses a temporary directory, never calls AWS)
.\.venv\Scripts\python.exe test_demo.py

# 3. Start the Flask development server in Local disk mode
.\.venv\Scripts\python.exe app.py
```

### Linux / macOS

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python test_demo.py
.venv/bin/python app.py
```

Visit **http://127.0.0.1:5000** and confirm the status pill shows **Local disk**.

---

## AWS S3 Integration

### 1. S3 Bucket Configuration
Create a private Amazon S3 general-purpose bucket with:
- **Block all public access:** Enabled (`ON`)
- **Default encryption:** Server-side encryption with Amazon S3 managed keys (**SSE-S3**)
- **Region:** Match your `AWS_REGION` (e.g., `<your-aws-region>`)

### 2. Regional SigV4 Client Behavior
In [storage.py](storage.py), when `S3_BUCKET` is set, CloudVault reads `AWS_REGION` and configures Boto3 explicitly with:
- `endpoint_url=f"https://s3.{region}.amazonaws.com"`
- `config=Config(signature_version="s3v4")`

Using the regional endpoint avoids legacy global-endpoint (`s3.amazonaws.com`) `AuthorizationQueryParametersError` mismatches on presigned URLs in non-`us-east-1` regions.

### 3. Local Development Against S3 (Temporary STS Auth)
Prefer short-lived credentials via `aws login` or IAM Identity Center (`aws configure sso`) rather than static IAM access keys in `~/.aws/credentials`:

```powershell
aws login --profile cloudvault
$env:AWS_PROFILE = "cloudvault"
$env:AWS_REGION  = "<your-aws-region>"
$env:S3_BUCKET   = "<your-s3-bucket-name>"
.\.venv\Scripts\python.exe app.py
```

*(Note: Files stored in `uploads/` during Local mode do not migrate automatically to S3, and vice versa.)*

---

## IAM Least-Privilege Role

[iam-policy.json](iam-policy.json) defines the minimum permissions CloudVault needs:

```json
{
 "Version":"2012-10-17",
 "Statement":[
  {"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::BUCKET_NAME","Condition":{"StringEquals":{"s3:prefix":"notes/"}}},
  {"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:DeleteObject"],"Resource":"arn:aws:s3:::BUCKET_NAME/notes/*"}
 ]
}
```

### How to Apply Safely
1. Create an **IAM Policy** in AWS IAM using [iam-policy.json](iam-policy.json) and replace both `BUCKET_NAME` placeholders with `<your-s3-bucket-name>`.
2. **For EC2 deployment:** Create an **IAM Role** with trusted entity **AWS service → EC2**, attach the scoped policy, and attach that role as the EC2 instance's **IAM Instance Profile**.
   - Boto3 automatically fetches short-lived temporary credentials from EC2 Instance Metadata Service (IMDSv2)—no access keys, `.env` files, or `~/.aws` credentials are stored on the server.
3. Do **not** paste `iam-policy.json` as an S3 bucket policy, and avoid using broad administrative roles (such as `AccountFullAccessRole`) in runtime environments.

---

## EC2 Deployment

CloudVault is deployed on an **Amazon EC2** instance running **Python 3.12** with no public application port (`5000`/`80`/`443`) opened in the EC2 Security Group:

1. **EC2 Instance & IAM Setup:**
   - AMI: Amazon Linux 2023 or Ubuntu LTS with **Python 3.12**.
   - IAM Instance Profile: Least-privilege CloudVault EC2 role attached (using [iam-policy.json](iam-policy.json)).
   - Security Group Inbound Rules: Allow **TCP Port 22 (SSH) only from your trusted IP** (`My IP`). Gunicorn stays bound to `127.0.0.1:5000` inside the instance.
2. **Install Dependencies on EC2 (Python 3.12):**
   ```bash
   sudo dnf update -y && sudo dnf install -y python3.12 python3.12-pip git   # Amazon Linux 2023
   # (On Ubuntu: sudo apt update && sudo apt install -y python3.12 python3.12-venv python3-pip git)

   git clone <your-github-repo-url> ~/CloudVault
   cd ~/CloudVault
   python3.12 -m venv .venv
   .venv/bin/pip install --upgrade pip
   .venv/bin/pip install -r requirements.txt gunicorn
   ```
3. **Smoke Test on EC2:**
   ```bash
   .venv/bin/python test_demo.py
   ```

---

## Gunicorn Configuration (1 Worker, gthread, 4 Threads)

Start CloudVault behind Gunicorn using the `gthread` worker class with `1` worker and `4` threads, bound strictly to EC2 localhost (`127.0.0.1:5000`):

```bash
.venv/bin/gunicorn --workers 1 --worker-class gthread --threads 4 --bind 127.0.0.1:5000 app:app
```

### Why `--workers 1 --worker-class gthread --threads 4`?
- **Single-process CSRF consistency (`--workers 1`):** In [app.py](app.py), `token = secrets.token_hex(32)` is generated in memory when the process starts. Running multiple Gunicorn worker processes would give each process a different CSRF token, causing `403 Forbidden` errors when a `POST /upload` or `POST /delete` hits a different worker than the `GET /` render. Keeping 1 worker guarantees a single consistent token across all requests.
- **Threaded concurrency (`--worker-class gthread --threads 4`):** Selecting the `gthread` worker class enables multithreaded request handling (4 concurrent threads) inside that single worker process, allowing Flask to handle simultaneous dashboard loads, S3 uploads, and presigned URL requests without blocking on network I/O.
- **Private binding (`--bind 127.0.0.1:5000`):** Keeps Gunicorn unreachable from outside the EC2 instance and pairs with `TRUSTED_HOSTS=["127.0.0.1", "localhost"]`.

---

## systemd Service Setup

Create `/etc/systemd/system/cloudvault.service` on the EC2 instance so CloudVault starts automatically on system boot (`systemd` automatic startup) and restarts automatically on failure:

```ini
[Unit]
Description=CloudVault Smart Academic Cloud Storage (Gunicorn)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ec2-user
Group=ec2-user
WorkingDirectory=/home/ec2-user/CloudVault
Environment="AWS_REGION=<your-aws-region>"
Environment="S3_BUCKET=<your-s3-bucket-name>"
ExecStart=/home/ec2-user/CloudVault/.venv/bin/gunicorn --workers 1 --worker-class gthread --threads 4 --bind 127.0.0.1:5000 app:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

*(Adjust `User`, `Group`, `WorkingDirectory`, and `ExecStart` paths if using `ubuntu` instead of `ec2-user`.)*

Enable automatic startup on boot, start the service immediately, and verify:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cloudvault
sudo systemctl status cloudvault
sudo journalctl -u cloudvault -f
```

---

## Ngrok HTTPS Tunnel & Basic Authentication

To provide a secure, HTTPS-encrypted interview demo URL without opening EC2 firewall ports (`80`/`443`/`5000`) or storing TLS certificates on the instance, CloudVault is exposed through an **Ngrok HTTPS tunnel** with **HTTP Basic Authentication** enforced at the Ngrok edge.

- **Live Demo URL:** https://stencil-undivided-mullets.ngrok-free.dev/

### Ngrok Setup on EC2

1. Configure your Ngrok authtoken (stored locally on the EC2 user profile—never committed to Git):
   ```bash
   ngrok config add-authtoken <NGROK_AUTHTOKEN>
   ```
2. Start the HTTPS tunnel forwarding to Gunicorn (`127.0.0.1:5000`) with Basic Authentication and `localhost` host-header rewriting (matching Flask `TRUSTED_HOSTS=["127.0.0.1", "localhost"]`):
   ```bash
   ngrok http 127.0.0.1:5000 --host-header=localhost --basic-auth="<DEMO_USERNAME>:<DEMO_PASSWORD>"
   ```
3. Visit **https://stencil-undivided-mullets.ngrok-free.dev/**, enter the demo Basic Auth credentials, and confirm the top-bar badge displays **AWS S3**.

---

## Optional Private Access via SSH Tunnel

For private administrative access without Ngrok, forward local port `8080` to EC2 port `5000` over SSH:

```bash
ssh -i "<PATH_TO_PRIVATE_KEY.pem>" -N -L 8080:127.0.0.1:5000 <ec2-user>@<EC2_PUBLIC_IP>
```

Then open **http://127.0.0.1:8080** in your browser. Press `Ctrl+C` in the SSH terminal to close the tunnel.

---

## Password-Protected Demo Limitations

While the live demo is protected by HTTPS and HTTP Basic Authentication at the Ngrok edge, it intentionally retains several demo-scope limitations:

1. **Shared Basic Auth Credential (No Per-User Accounts):** Authentication is enforced via a single shared Ngrok Basic Auth username/password rather than individual user accounts, sign-up flows, or role-based access control inside Flask.
2. **Single Shared S3 Namespace:** All authenticated visitors access the same `notes/` prefix in the S3 bucket—anyone with the Basic Auth credentials can view, upload, download, and delete files.
3. **Ephemeral Tunnel Availability:** The live URL (`https://stencil-undivided-mullets.ngrok-free.dev/`) is reachable only while the Ngrok agent process is active on the EC2 instance (and free-tier Ngrok tunnels may display an initial browser interstitial notice).
4. **In-Memory CSRF Token:** [app.py](app.py) generates `token = secrets.token_hex(32)` in process memory; restarting `cloudvault.service` rotates the token and requires refreshing open browser tabs.
5. **Extension-Only Validation & 5 MiB Limit:** Uploads enforce extension allowlisting (`.txt`, `.pdf`, `.png`, `.jpg`, `.jpeg`), `secure_filename()`, and a `5 MiB` cap, without deep MIME inspection or malware scanning.

---

## Testing Results

### Automated Local Test Suite (`test_demo.py`)
- Executed `.\.venv\Scripts\python.exe test_demo.py` (isolated `tempfile.TemporaryDirectory`, `S3_BUCKET` unset):
  - `GET /` → `HTTP 200`
  - `POST /upload` without CSRF token → `HTTP 403`
  - Duplicate filename uploads (`Cloud.txt` × 2 under `IT / Sem5`) → `HTTP 302`, 2 distinct entries stored
  - Search filtering (`/?q=Sem5` matches, `/?q=Sem6` excludes)
  - Download byte verification (`b"hello"`)
  - `POST /delete/<key>` → `HTTP 302`, file count decremented to `1`
  - **Result:** `Local demo passed` (exit code `0`)

### End-to-End Local & Live AWS S3 Verification
Verified against a running Flask instance in both **Local disk** mode (`10/10` live HTTP checks) and real **AWS S3** mode (while preserving existing user PDFs in S3):

| Check | Mode | Observed Result |
|---|---|---|
| Home page & mode badge | Local & AWS S3 | `HTTP 200`; `Local disk` / `AWS S3` badge and static assets (`style.css`, `script.js`) served |
| File upload & organization | Local & AWS S3 | `POST /upload` → `HTTP 302`; stored under `notes/<Dept>/Sem<N>/<uuid>_<name>` |
| Duplicate filename handling | Local | Multiple uploads of identical filename preserved with unique 32-hex UUID prefixes |
| Search & empty state | Local & AWS S3 | Query filtering (`Sem5`, `CSE`, `Sem4`, filename) and `"No notes found."` empty state verified |
| File download | Local & AWS S3 | Local `HTTP 200` byte match; S3 `HTTP 302` to 60s regional SigV4 presigned URL → S3 `HTTP 200` byte match |
| File deletion | Local & AWS S3 | `POST /delete/<key>` → `HTTP 302`; temporary test objects removed while existing PDFs remained intact |
| Validation & CSRF enforcement | Local & AWS S3 | Disallowed extensions (`.py`, `.exe`) and invalid categories → `HTTP 400`; missing CSRF → `HTTP 403` |
| Repository secret scan | Git index | `0` credential, token, account ID, or private key patterns across all tracked files |

---

## Future Improvements

- **User Authentication & Access Control:** Add Amazon Cognito or Flask-Login authentication with per-user S3 prefixes (`notes/<user_id>/...`) before ever exposing the service publicly.
- **External Session/CSRF Store:** Move CSRF state out of in-memory process globals (e.g., signed `Flask-WTF` cookies or Redis) so Gunicorn can scale horizontally across multiple workers.
- **HTTPS Reverse Proxy:** Place Nginx/Caddy with TLS in front of Gunicorn if transitioning from private SSH-tunnel access to an authenticated internal or public domain.
- **Deep File Inspection & Malware Scanning:** Validate file magic bytes (not just filename extensions) and integrate asynchronous S3 event-driven scanning (AWS Lambda + ClamAV).
- **Metadata Indexing & Pagination:** Store object metadata in Amazon DynamoDB to support fast server-side filtering, pagination, and audit logs as bucket size grows.
- **CI/CD Automation:** Add a GitHub Actions workflow to run `test_demo.py`, linting, and automated secret scanning on pull requests.
