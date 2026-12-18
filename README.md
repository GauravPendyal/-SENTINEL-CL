# SENTINEL-CL — AI Malware Intelligence & Continual Learning Platform

SENTINEL-CL is a cybersecurity research and malware static-intelligence platform built on FastAPI, SQLAlchemy/Alembic, scikit-learn, SHAP, `pefile`, ReportLab, and a dark-graphite analytical frontend.

---

## Core Capabilities

1. **Static PE Forensics (`backend/analysis/`)**: Multipart binary upload, magic-byte file identification, real SHA-256/SHA-1/MD5 hashing from raw bytes, `pefile` extraction (headers, sections, per-section entropy, RWX permissions, imports, suspicious API categories, exports, resources, Authenticode directory presence, malformed PE detection), and deterministic IOC + MITRE ATT&CK extraction.
2. **Dual-Mode Classification (`backend/ml/`)**:
   - **Mode A (`heuristic`)**: Deterministic static heuristic rule assessment (zero random jitter, explicit rule attribution and limitations).
   - **Mode B (`ml_inference`)**: Validated, calibrated `CalibratedClassifierCV(RandomForestClassifier)` artifact inference with uncertainty gating (`Unknown / Unclassified`), SHAP `TreeExplainer` feature attributions, and full evaluation metrics (`accuracy`, `precision`, `recall`, `macro_f1`, `weighted_f1`, `ROC-AUC`, `PR-AUC`, `Brier`, `ECE`, `FPR`, `FNR`, confusion matrix).
3. **Continual Learning & Conditional GAN Replay Observatory (`backend/ml/continual.py`)**: Real neural MLP + Conditional Feature GAN benchmark comparing `noreplay`, `standard_replay`, `gan_unfiltered`, `gan_perbatch`, and `gan_perclass`, tracking Average Accuracy, Final Accuracy, Forgetting Measure, Backward Transfer, per-task progression, and class-wise retention with versioned checkpoints.
4. **Threat Relationship Graph (`backend/intelligence/graph.py`)**: Provenance-tracked graph connecting scans, predicted families, extracted IOCs, MITRE ATT&CK techniques, and external TI records.
5. **Threat Hunting Workbench & Investigation Cases (`backend/intelligence/hunting.py`)**: Multi-criteria search across hashes, filenames, families, risk levels, IOCs, and ATT&CK techniques, with case grouping and analyst notes.
6. **Configurable Threat Intelligence & Remote Sandbox (`backend/integrations/`)**: Optional backend-only adapters for VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB, MITRE ATT&CK, and Cuckoo/CAPE sandbox (explicitly `unconfigured` / `unavailable` until configured; never executes samples on the host).
7. **Incident Report Generator (`backend/services/report_service.py`)**: Structured JSON and formatted PDF exports.
8. **Evidence-Grounded AI Security Assistant (`backend/services/chat_service.py`)**: Context-aware security assistant with scan evidence attachment, local KB, and optional OpenAI/Anthropic routing.

---

## Architecture Summary

```
SENTINEL-CL/
├── backend/
│   ├── api/            # FastAPI routers & RBAC dependencies
│   ├── core/           # Settings, SQLAlchemy 2.0 DB, logging, safe exception handlers
│   ├── security/       # bcrypt + JWT auth, sliding-window rate limiter, headers, validation
│   ├── models/         # SQLAlchemy ORM schema (18 tables)
│   ├── schemas/        # Pydantic v2 request/response contracts
│   ├── analysis/       # Hashing, magic-byte file ID, pefile parser, IOC/MITRE extractor
│   ├── ml/             # Feature schema, heuristic, calibrated ML, SHAP, eval, CL+GAN
│   ├── intelligence/   # 20-family catalog, relationship graph, threat hunting
│   ├── integrations/   # Threat Intel & Cuckoo/CAPE sandbox adapters
│   ├── services/       # Staged scan workflow, PDF/JSON reports, AI assistant
│   └── tests/          # Unit, ML, security, and end-to-end API tests
├── frontend/           # Dark-graphite SPA (11 operational/research views)
├── migrations/         # Alembic schema migrations
├── docs/               # Audit, architecture, API, ML, CL, security, integrations, roadmap
├── .github/workflows/  # CI pipeline (ruff, pytest)
├── run.py
└── requirements.txt
```

---

## Quick Start (Local Development)

### 1. Install Dependencies
```bash
python -m pip install -r requirements.txt
```

### 2. Configure Environment
```bash
cp .env.example .env
```
By default (`ENV=development`), SENTINEL-CL runs fully locally with SQLite, local KB AI assistant, and no paid API keys required.

### 3. Apply Database Migrations
```bash
alembic upgrade head
```

### 4. Start the Server
```bash
python run.py --reload
```
- Web UI: `http://127.0.0.1:8000`
- Swagger API Docs: `http://127.0.0.1:8000/api/docs`

### 5. First-Time Sign In
Register an account in the UI modal (or `POST /api/auth/register`). The **first registered user** automatically receives the `admin` role; subsequent registrations receive `analyst`.

---

## ML Artifacts & Continual Learning Setup

- No pre-trained model weights are committed to version control.
- Use **Model Laboratory -> Train, Evaluate & Activate** (or `POST /api/ml/train`) to train a calibrated RandomForest model on the built-in reproducible benchmark (`synthetic_pe_benchmark_v1`), inspect its evaluation metrics, and activate it for Mode B (`ml_inference`).
- Use **Continual Learning -> Run All 5 Replay Strategies** (or `POST /api/continual/run`) to execute real continual-learning + GAN replay experiments and inspect forgetting curves.

---

## Threat Intelligence & Sandbox Configuration

All external integrations are **disabled by default**:
- **Threat Intelligence**: Set `VIRUSTOTAL_API_KEY`, `MALWAREBAZAAR_API_KEY`, `URLHAUS_AUTH_KEY`, or `ABUSEIPDB_API_KEY` in `.env`. Keys remain strictly on the backend.
- **Remote Sandbox**: Set `SANDBOX_ENABLED=true`, `SANDBOX_PROVIDER=cape|cuckoo`, `SANDBOX_BASE_URL`, `SANDBOX_API_TOKEN`, and `RETAIN_UPLOADED_SAMPLES=true` if dispatching retained samples to an isolated remote sandbox. Malware is never executed on the application server.

---

## Running Tests & Linting

```bash
pytest backend/tests -v
ruff check backend
```

---

## Known Limitations & Security Considerations

- **Benchmark Training Data**: Built-in ML training and continual-learning suites use deterministic synthetic PE feature distributions (`synthetic_pe_benchmark_v1` / `cl_synthetic_benchmark`) for reproducibility; supply real labeled PE feature corpora (e.g., EMBER/BODMAS) before relying on Mode B predictions in production SOC environments.
- **Static Analysis Scope**: Static PE inspection cannot unpack obfuscated runtime payloads or observe dynamic execution without a configured external sandbox.
- **Sample Retention**: `RETAIN_UPLOADED_SAMPLES` defaults to `false` so raw binaries are hashed and inspected in memory without persisting live malware to disk unless explicitly enabled.
