# SENTINEL-CL Security Architecture

## Implemented Protections

- **Authentication & RBAC (`backend/security/auth.py`, `backend/api/deps.py`)**:
  - `bcrypt` (12 rounds) password hashing; plaintext passwords are never stored or logged.
  - Signed JWT bearer tokens (`PyJWT`) with configurable expiry (`JWT_EXPIRE_MINUTES`).
  - Three hierarchical roles: `viewer` (read/chat/reports), `analyst` (scan/train/hunt/cases/intel/sandbox), `admin` (user role management, scan deletion, audit log access).
  - Production startup enforces `JWT_SECRET_KEY >= 16 chars` when `ENV=production`.
- **Upload & File Handling (`backend/security/validation.py`)**:
  - Strict size limit (`MAX_UPLOAD_SIZE_MB`, returns `413`).
  - Extension and MIME allowlists (`415` on unsupported formats).
  - Client filenames sanitized (`sanitize_filename`); storage paths guarded against `..` and symlink escape (`safe_storage_path`).
  - Raw sample retention defaults to `false` (`RETAIN_UPLOADED_SAMPLES=false`). Samples are never executed on the application host.
- **HTTP Hardening (`backend/security/headers.py`, `backend/security/rate_limit.py`, `backend/main.py`)**:
  - Sliding-window rate limiter (`RATE_LIMIT_PER_MINUTE`, stricter `UPLOAD_RATE_LIMIT_PER_MINUTE`) returning `429` + `Retry-After`.
  - Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on `/api/*`, and `Content-Security-Policy` on HTML pages.
  - Explicit `CORS_ORIGINS` list (wildcards `*` stripped; `allow_credentials=False`).
  - Sanitized exception handlers (`backend/core/exceptions.py`) prevent stack trace or secret leakage.
- **Frontend XSS & Secret Isolation (`frontend/js/`)**:
  - All dynamic values rendered via `SentinelAPI.esc()`.
  - Zero API keys or direct third-party calls in browser JavaScript.
- **Audit Logging**: Login attempts, registrations, uploads, model training/activation, sandbox jobs, cases, and role changes are recorded in `audit_logs`.
