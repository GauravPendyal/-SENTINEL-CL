# SENTINEL-CL Architecture

## 1. Architectural Principles

- **Modular Monolith**: Clean separation of concerns across `api/`, `services/`, `ml/`, `analysis/`, `intelligence/`, `integrations/`, `security/`, `models/`, `schemas/`, and `core/`, appropriate for single-developer maintainability without microservice overhead.
- **Lifespan-Managed Initialization**: Alembic migrations, reference family seeding, and active ML artifact loading run inside FastAPI's `lifespan` context manager (`backend/main.py`), eliminating import-time side effects.
- **Truthful Mode Separation**: Heuristic rules (`Mode A: heuristic`) and calibrated ML models (`Mode B: ml_inference`) never impersonate one another.

## 2. Backend Layers

| Layer | Directory | Responsibility |
|-------|-----------|----------------|
| Configuration & DB | `backend/core/` | Pydantic settings, SQLAlchemy 2.0 engine/session, structured JSON logging, sanitized error handlers |
| Security | `backend/security/` | bcrypt password hashing, JWT tokens, RBAC (`viewer`/`analyst`/`admin`), rate limiting, security headers, upload & path validation |
| Persistence | `backend/models/`, `migrations/` | 18 normalized relational tables + Alembic batch-safe migrations |
| Static Analysis | `backend/analysis/` | Byte hashing, magic-byte identification, `pefile` parsing, IOC & MITRE ATT&CK extraction |
| Machine Learning | `backend/ml/` | Canonical 10-feature validator, heuristic scorer, calibrated RF loader, SHAP `TreeExplainer`, evaluation metrics, NumPy MLP + Conditional GAN continual learning |
| Intelligence | `backend/intelligence/` | 20-family catalog, provenance-tracked relationship graph, multi-criteria threat hunting |
| Integrations | `backend/integrations/` | VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB, MITRE ATT&CK, and remote Cuckoo/CAPE sandbox |
| Workflows | `backend/services/` | End-to-end 11-stage scan pipeline, JSON/PDF report generator, context-aware AI assistant |
| HTTP API | `backend/api/` | Thin FastAPI routers with dependency-injected DB sessions, auth, RBAC, and audit logging |

## 3. Scan Processing Pipeline

```
multipart/form-data upload
  └─▶ 1. Upload Validation (size, ext, MIME, filename sanitization)
  └─▶ 2. Magic-Byte Identification (MZ/PE, ELF, PDF, ZIP, text)
  └─▶ 3. Cryptographic Hashing (SHA-256, SHA-1, MD5 on raw bytes)
  └─▶ 4. PE Parsing (pefile headers, sections, entropy, imports, exports, resources, Authenticode)
  └─▶ 5. IOC & MITRE ATT&CK Extraction
  └─▶ 6. Canonical Feature Vector Validation
  └─▶ 7. Mode Selection (auto | heuristic | ml_inference) + Probability Calibration
  └─▶ 8. Uncertainty Gate (Unknown / Unclassified) & SHAP / Rule Explainability
  └─▶ 9. Relational Persistence (Sample, Scan, ExtractedIndicator) + Graph Edges
```

## 4. Frontend Architecture

The frontend (`frontend/index.html`, `frontend/css/styles.css`, `frontend/js/*.js`) is a dependency-free vanilla ES module SPA using Chart.js for analytical visualizations, `sessionStorage` JWT bearer authentication, strict HTML escaping (`SentinelAPI.esc`), and 11 operational/research views.
