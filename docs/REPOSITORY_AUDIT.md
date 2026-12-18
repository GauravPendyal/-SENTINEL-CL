# SENTINEL-CL — Complete Repository Audit

**Audit Date:** 2026-12-18  
**Audited Commit:** `2a068ba` (`first commit`)  
**Scope:** Every tracked file in `https://github.com/GauravPendyal/-SENTINEL-CL`

---

## 1. Executive Summary

SENTINEL-CL is currently a **single-commit prototype** consisting of a minimal FastAPI backend (`backend/`) and a vanilla HTML/CSS/JS single-page application (`frontend/`), plus a legacy monolithic prototype (`page.html`) and a tracked SQLite database (`database/sentinel.db`) containing 3 test rows.

While the UI presents a "Continual Malware Learning · GAN Replay · XAI" narrative across 20 malware families and 11 incremental tasks, **zero machine-learning code, zero model weights, zero GAN generators/discriminators, zero training scripts, zero datasets, and zero real PE binary parsing exist anywhere in the repository.** All predictions are currently produced by an uncalibrated 6-feature heuristic with random score jitter, fake SHA-256 hashes derived from filenames, client-side `Math.random()` feature generation on file drop, and hardcoded experimental charts.

---

## 2. Existing Architecture Inventory

### Tracked Files (`git ls-files`)
| File | Role | Status / Notes |
|------|------|----------------|
| `run.py` | Uvicorn launcher (`python run.py --reload`) | Functional wrapper around `uvicorn.run("backend.main:app", ...)` |
| `requirements.txt` | 8 core dependencies (`fastapi`, `uvicorn`, `sqlalchemy`, `pydantic`, `python-multipart`, `httpx`, `python-dotenv`, `aiofiles`) | `python-multipart` and `aiofiles` are installed but **unused**; lacks `pefile`, `scikit-learn`, `torch`, `alembic`, `reportlab`, `bcrypt`, `PyJWT`, `pytest` |
| `.env.example` | Documents `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `HOST`, `PORT`, `ENV` | Minimal; no auth secret, DB URL, upload limits, sandbox, or threat intel keys |
| `README.md` | Project overview & API docs | References `webpage/` directory (stale), advertises hardcoded `model_accuracy: 30.9` |
| `backend/__init__.py` | Package marker | Empty comment |
| `backend/database.py` | SQLAlchemy engine (`sqlite:///.../database/sentinel.db`), `SessionLocal`, `Base`, `get_db` | Uses deprecated `sqlalchemy.ext.declarative.declarative_base` |
| `backend/models.py` | ORM models: `User`, `Scan`, `ChatLog` | `User` is completely unused; `Scan` lacks file metadata, mode, model version, indicators, relationships |
| `backend/schemas.py` | Pydantic models for `/api/scan`, `/api/scans`, `/api/chat`, `/api/families`, `UserCreate`/`UserResponse` | `UserCreate`/`UserResponse` unused |
| `backend/scanner.py` | Heuristic classifier (`classify`, `_compute_risk_score`, `FAMILIES`, `STRATEGY_ACCURACY`, dead `_build_explanation`) | Contains random jitter, fake SHA-256, hardcoded strategy accuracy, unused `eval()` function |
| `backend/chat.py` | KB + OpenAI + Anthropic + fallback assistant | Broken boolean expression on lines 73 & 75 short-circuits KB lookup |
| `backend/main.py` | FastAPI app with `/health`, `POST /api/scan`, `GET /api/scans`, `POST /api/chat`, `GET /api/families`, catch-all SPA serving | Runs `Base.metadata.create_all` at import time; wide-open CORS; no auth/rate-limiting |
| `frontend/index.html` | 1,041-line SPA with 9 views + floating chat widget | Light SaaS theme; hardcoded KPIs & tables; loads Chart.js 4.4.1 from CDN |
| `frontend/css/styles.css` | 1,526-line stylesheet | Clean CSS variables, light theme (`#F7F8FC`) |
| `frontend/js/main.js` | `TASKS`, `FAMILIES`, `PRESETS`, `nav()`, helpers | Hardcodes all 11 CL tasks & 20 families |
| `frontend/js/scanner.js` | Drag/drop handler, presets, fake scan log animation, `POST /api/scan`, local fallback, radar/XAI/similarity rendering | Generates random features on file drop; generates random similarity bars; never uploads file bytes |
| `frontend/js/dashboard.js` | Dashboard charts, CL visualizer, `/api/scans` table | Hardcodes task accuracies & replay toggle data |
| `frontend/js/charts.js` | Replay Lab slider chart, Malware Explorer (`/api/families` + fallback), Threat Intel charts, Radar chart | Hardcodes Threat Intel metrics (`778`, `219`, `9k`, `Trojan: 312`, etc.) |
| `frontend/js/chat.js` | Chat widget client logic | Duplicates `SECURITY_KB`; falls back to calling `https://api.anthropic.com/v1/messages` directly from browser |
| `page.html` | 3,642-line legacy single-file HTML prototype | Dead duplicate of `frontend/` |
| `backend/__pycache__/*.pyc` | 7 compiled Python 3.13 bytecode files | Accidentally committed; should not be tracked |
| `database/sentinel.db` | Live SQLite DB with 3 rows (`scans`: 3, `users`: 0, `chat_logs`: 0) | Accidentally committed runtime artifact |

---

## 3. Confirmed Problems (Severity, Root Cause, Solution)

### Critical (P0)

1. **No Real File Upload or PE Parsing (`frontend/js/scanner.js`, `backend/main.py`)**
   - *Root Cause:* `loadFile()` inspects only `file.name` and `file.size` in the browser and synthesizes random entropy, imports, sections, API calls, and strings via `Math.random()`. File bytes are never transmitted to the backend (`python-multipart` in `requirements.txt` is unused).
   - *Solution:* Add `POST /api/scans/upload` (`multipart/form-data`) with MIME/magic-byte/PE header validation, configurable size cap, real SHA-256 hashing of uploaded bytes, and genuine `pefile` static extraction (headers, sections, per-section entropy, imports, exports, timestamps, resources, Authenticode signature presence, indicators). Reject malformed/unsupported files explicitly instead of fabricating features.

2. **Fake SHA-256 Hashing (`backend/scanner.py:285`, `frontend/js/scanner.js:186`)**
   - *Root Cause:* Backend computes `sha256_of(req.filename + str(int(score * 100)))`; frontend fallback computes `sha256(currentFileName + (Date.now() % 10000))`. Identical files produce different hashes if score jitter or timestamp changes.
   - *Solution:* Compute SHA-256 exclusively from actual raw file bytes (`hashlib.sha256(file_bytes).hexdigest()`). For metadata-only heuristic submissions without raw bytes, clearly record `sha256: null` or explicit metadata-input identifier rather than pretending a filename hash is a file digest.

3. **Stochastic Jitter in Security Classification (`backend/scanner.py:127`, `frontend/js/scanner.js:167`)**
   - *Root Cause:* `score += (random.random() - 0.5) * 8` introduces non-deterministic +/-4 risk-score noise on every call.
   - *Solution:* Remove all randomness from inference and heuristic scoring. Ensure identical inputs, model version, and configuration produce bit-for-bit reproducible predictions.

4. **Misrepresented Heuristic Engine & Fabricated Model Accuracy (`backend/scanner.py:23-28`, `frontend/index.html`)**
   - *Root Cause:* `_compute_risk_score()` is a hand-coded `if/elif` rule set presented as a neural network (`Forward pass: Layer 1 (6->16, ReLU)...`, `model_accuracy: 30.9`). No trained weights or PyTorch/sklearn models exist.
   - *Solution:* Separate **Mode A (`heuristic`)** and **Mode B (`ml_inference`)**. Implement a genuine, reproducible ML training, calibration, and evaluation pipeline (plus optional PyTorch continual-learning + GAN replay pipeline) that persists versioned model artifacts and actual evaluation metrics (`accuracy`, `precision`, `recall`, `macro_f1`, `weighted_f1`, confusion matrix, ROC-AUC, PR-AUC, ECE/Brier calibration, FPR/FNR).

5. **Broken Boolean Precedence in Chat Knowledge Base (`backend/chat.py:73,75`)**
   - *Root Cause:* `if "continual" or "incremental" in lower:` evaluates `"continual"` as truthy, matching **every** query that didn't hit `ransomware`/`entropy`/`forget` first, completely blocking `gan`, `replay`, `trojan`, `api`, `pe`, OpenAI, and Anthropic calls.
   - *Solution:* Fix membership checks (`any(k in lower for k in (...))`), refactor assistant into a context-aware security assistant service with explicit evidence grounding, provider abstraction, and conversation persistence.

6. **Unsafe Browser-Side External LLM Call (`frontend/js/chat.js:55-68`)**
   - *Root Cause:* When `/api/chat` fails, frontend attempts a direct `fetch('https://api.anthropic.com/v1/messages')` from browser JS.
   - *Solution:* Remove all direct third-party AI/TI calls from frontend JS. Route all AI assistant and threat intelligence queries exclusively through authenticated backend endpoints.

### High (P1)

7. **Security Vulnerabilities & Missing Access Controls (`backend/main.py`, `backend/scanner.py`)**
   - *Problems:*
     - `CORSMiddleware` sets `allow_origins=["*"]` combined with `allow_credentials=True` (unsafe and invalid per CORS spec).
     - Zero authentication, authorization, session management, or rate limiting.
     - Unused `_build_explanation` in `backend/scanner.py:192` contains `eval(top_feature)`.
     - `Base.metadata.create_all(bind=engine)` runs at import time instead of app lifespan / Alembic migrations.
     - Unbounded `GET /api/scans` without max limit enforcement or filtering.
     - No security headers (`X-Content-Type-Options`, `X-Frame-Options`, `CSP`, `Referrer-Policy`).
     - No XSS escaping when rendering filenames/strings into `innerHTML` in `frontend/js/scanner.js` and `dashboard.js` (stored/reflected XSS risk if a malicious filename contains `<img onerror=...>`).
   - *Solution:* Add JWT + bcrypt authentication with RBAC (`admin`, `analyst`, `viewer`) while keeping configurable guest/demo read or local dev usability cleanly governed, strict CORS config, rate limiting, security headers middleware, input/path sanitization, HTML escaping helper (`escapeHtml`) across all frontend `innerHTML` interpolations, and Alembic migrations.

8. **Fabricated XAI, Behavior Simulation & Family Similarity (`frontend/js/scanner.js:266-367`)**
   - *Root Cause:* XAI bars are simple `value / arbitrary_max * 100` percentages; Behavior Tree fabricates DLL/API names (`CreateProcess`, `WinSock2.h` — note `.h` header instead of `ws2_32.dll`!) from thresholds; Family Similarity uses `Math.random()`.
   - *Solution:* Replace with genuine PE-extracted imports, sections, entropy distribution, suspicious API categorization, SHAP/permutation/model feature contributions with direction of influence, uncertainty (`Unknown / Unclassified` when confidence/margin is low), and deterministic cosine/feature-distance or calibrated multi-class probabilities for family attribution.

9. **Non-Existent Continual Learning & GAN Artifacts (`frontend/js/main.js`, `charts.js`, `dashboard.js`)**
   - *Root Cause:* `TASKS` and `updateGANChart()` display static arrays from an external/prior experiment with no code, checkpoints, or datasets in the repo.
   - *Solution:* Build a real PyTorch continual-learning + GAN generative replay research module (`backend/ml/continual.py`) supporting `noreplay`, `standard_replay`, `gan_unfiltered`, `gan_perbatch`, and `gan_perclass`, tracking real metrics (average accuracy, forgetting measure, backward transfer, per-task accuracy, class-wise retention) on reproducible synthetic/benchmark PE feature datasets, storing versioned checkpoints & experiment runs in DB, and clearly distinguishing stored experimental runs from production inference.

10. **Fabricated Threat Intelligence & Missing Capabilities (`frontend/js/charts.js:104-157`)**
    - *Root Cause:* Threat Intel page shows hardcoded numbers (`778`, `219`, `9k`, `Trojan: 312`, `.exe: 445`) unrelated to database contents or external feeds.
    - *Solution:* Compute live analytics from the database, implement configurable external TI adapters (VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB, MITRE ATT&CK) with explicit `unconfigured` / `unavailable` states, caching, provenance tracking, plus Threat Relationship Graph, Threat Hunting Workbench, Safe Sandbox Adapter (Cuckoo/CAPE), and PDF/JSON Incident Reports.

### Medium (P2)

11. **Duplicate / Dead Code & Tracked Runtime Artifacts**
    - `page.html` duplicates the entire frontend in a single 3,642-line file.
    - `backend/__pycache__/*.pyc` and `database/sentinel.db` are tracked in Git.
    - No `.gitignore` file exists.
    - Frontend duplicates `classifyFileLocally()` and `SECURITY_KB` from backend.
    - *Solution:* Add `.gitignore`, untrack `__pycache__/*.pyc` and `database/sentinel.db` (`git rm --cached`, preserving local DB file during transition/migration), remove dead `page.html` and `_build_explanation` `eval()`, and centralize logic on the backend.

---

## 4. What Functionality Can Be Retained

- **FastAPI + Uvicorn + SQLAlchemy stack** (`run.py`, `backend/main.py` structure, `get_db` dependency pattern).
- **20 Malware Family taxonomy & descriptions** (`FAMILIES`, `_FAMILY_DESCS`, `_FAMILY_BEHAVIORS`, `_FAMILY_EXAMPLES`) as reference knowledge catalog (enhanced with MITRE ATT&CK mappings).
- **Core API route compatibility** (`/health`, `POST /api/scan`, `GET /api/scans`, `POST /api/chat`, `GET /api/families`) preserved and extended rather than arbitrarily broken, with updated frontend consumers.
- **Vanilla JS + Chart.js architecture** (zero Node build-step friction, fast local execution) upgraded to modular dark-graphite UI with clean API integration and XSS-safe rendering.
- **Existing SQLite scan records** in `database/sentinel.db` preserved via safe schema migration.

---

## 5. Dependency Graph & Implementation Order

1. **Phase 1 — Stabilization & Security:** `.gitignore`, untrack `.pyc`/`sentinel.db`, remove `page.html` & `eval()` & randomness & fake hashes, fix `chat.py`, modularize `backend/` package (`core/`, `security/`, `models/`, `schemas/`, `repositories/`, `services/`, `api/`), add Alembic migrations, auth/RBAC, rate limiting, security headers, strict CORS, and Phase 1 tests.
2. **Phase 2 — Real Analysis & ML Pipeline:** Multipart file upload + validation + SHA-256 + `pefile` static extraction (`analysis/`), deterministic heuristic mode (`heuristic`) + real scikit-learn/calibrated ML pipeline (`ml/`) with training/evaluation/SHAP-compatible attribution and `Unknown / Unclassified` handling.
3. **Phase 3 — Continual Learning Observatory:** PyTorch MLP + conditional/feature GAN replay (`ml/continual.py`), real benchmark runner for all 5 replay strategies, forgetting/BWT/retention metrics, model/checkpoint versioning, DB persistence.
4. **Phase 4 — Intelligence Expansion:** Threat Relationship Graph (`intelligence/graph.py`), Threat Hunting Workbench & Cases/Notes, MITRE ATT&CK & external TI adapters (`integrations/`), PDF/JSON Report Generator.
5. **Phase 5 — Sandbox Integration:** Cuckoo/CAPE adapter (`integrations/sandbox.py`), job tracking, behavioral indicator normalization, safe `unavailable` state when unconfigured.
6. **Phase 6 — Frontend Redesign, Docs, CI & End-to-End Verification:** Dark graphite research UI across all 11 views, full `docs/*.md` + `README.md`, `.github/workflows/ci.yml`, full test suite execution and live server verification.
