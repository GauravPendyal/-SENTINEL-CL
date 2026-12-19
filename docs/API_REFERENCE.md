# SENTINEL-CL API Reference

Interactive Swagger documentation is served at `/api/docs` and ReDoc at `/api/redoc`.
When `AUTH_REQUIRED=true` (default), protected endpoints require `Authorization: Bearer <jwt>`.

## System & Auth

| Method | Path | Role | Description |
|--------|------|------|-------------|
| `GET` | `/health` | Public | Liveness probe and active classification mode |
| `POST` | `/api/auth/register` | Public | Register user (1st user = `admin`, others = `analyst`) |
| `POST` | `/api/auth/login` | Public | Authenticate with email + password; returns JWT |
| `GET` | `/api/auth/me` | Viewer+ | Current authenticated user profile |
| `GET` | `/api/auth/users` | Admin | List registered users |
| `PATCH` | `/api/auth/users/{id}/role` | Admin | Update user RBAC role |
| `GET` | `/api/overview` | Viewer+ | Operational KPIs, model health, recent scans & cases |
| `GET` | `/api/settings/config` | Viewer+ | Sanitized runtime configuration (zero secrets) |
| `GET` | `/api/settings/audit-logs` | Admin | Security audit log entries |

## Scanner & Sample Intelligence

| Method | Path | Role | Description |
|--------|------|------|-------------|
| `POST` | `/api/scans/upload` | Analyst+ | `multipart/form-data` binary upload (`file`, `analysis_mode`, `strategy`) |
| `POST` | `/api/scan` | Analyst+ | Metadata-only feature classification (`ScanRequest`) |
| `GET` | `/api/scans` | Viewer+ | Paginated scan history (`skip`, `limit`, `verdict`, `mode`) |
| `GET` | `/api/scans/{scan_id}` | Viewer+ | Full sample detail (PE metadata, XAI, stages, IOCs, MITRE) |
| `DELETE` | `/api/scans/{scan_id}` | Admin | Delete a scan record |

## Machine Learning & Continual Learning

| Method | Path | Role | Description |
|--------|------|------|-------------|
| `GET` | `/api/ml/models` | Viewer+ | Registered model versions and latest evaluation summaries |
| `POST` | `/api/ml/train` | Analyst+ | Train, calibrate & optionally activate `transfer_gan_mlp` or `calibrated_rf` |
| `POST` | `/api/ml/transfer/adapt` | Analyst+ | Incrementally adapt a `TransferGANClassifier` using internal GAN memory replay + L2-SP + KD |
| `POST` | `/api/ml/models/{version}/activate` | Analyst+ | Validate SHA-256 and load model artifact into `ModelRegistry` |
| `GET` | `/api/ml/evaluations` | Viewer+ | Stored evaluation runs with confusion matrices & calibration metrics |
| `GET` | `/api/continual/experiments` | Viewer+ | List stored continual-learning & GAN replay experiments |
| `POST` | `/api/continual/run` | Analyst+ | Run multi-strategy continual learning + GAN replay benchmark |
| `GET` | `/api/continual/experiments/{exp_id}` | Viewer+ | Detailed task curves, forgetting measure, BWT, class retention |

## Intelligence, Hunting, Graph, Sandbox, Reports & Chat

| Method | Path | Role | Description |
|--------|------|------|-------------|
| `GET` | `/api/families` | Public | 20 reference malware families with ATT&CK mappings |
| `GET` | `/api/intel/providers` | Viewer+ | Configuration status for VT, MalwareBazaar, URLhaus, AbuseIPDB, ATT&CK |
| `POST` | `/api/intel/lookup` | Analyst+ | Query configured TI providers with TTL caching & provenance |
| `GET` | `/api/intel/analytics` | Viewer+ | Live DB-derived detection breakdown & trends |
| `GET` | `/api/graph` | Viewer+ | Threat Relationship Graph (`search`, `relationship_type`, `limit`) |
| `GET` | `/api/hunting/search` | Viewer+ | Multi-criteria hunt (`q`, `sha256`, `filename`, `family`, `risk_level`, `mitre_id`) |
| `GET/POST` | `/api/cases` | Viewer+/Analyst+ | List or create investigation cases |
| `GET/PATCH` | `/api/cases/{case_id}` | Viewer+/Analyst+ | Inspect or update investigation case |
| `POST` | `/api/cases/{case_id}/notes` | Analyst+ | Append investigation note linked to optional `scan_id` |
| `GET` | `/api/sandbox/status` | Viewer+ | Remote sandbox configuration availability |
| `GET` | `/api/sandbox/health` | Viewer+ | Remote sandbox reachability check |
| `POST` | `/api/sandbox/submit` | Analyst+ | Submit retained sample to remote Cuckoo/CAPE sandbox |
| `POST` | `/api/sandbox/submissions/{id}/poll` | Analyst+ | Poll sandbox job and normalize behavioral telemetry |
| `GET` | `/api/reports/{scan_id}/json` | Viewer+ | Machine-readable JSON incident report |
| `GET` | `/api/reports/{scan_id}/pdf` | Viewer+ | Formatted PDF incident report (`application/pdf`) |
| `POST` | `/api/chat` | Viewer+ | Context-aware AI assistant (`message`, `conversation_id`, `scan_id`) |
