# SENTINEL-CL — AI Malware Intelligence Platform

> A full-stack web application that classifies malware using **continual learning with GAN-based generative replay**, solving catastrophic forgetting across 20 malware families.

---

## Project Structure

```
webpage/
├── frontend/
│   ├── index.html          ← Main HTML page (no inline JS/CSS)
│   ├── css/
│   │   └── styles.css      ← All application styles
│   └── js/
│       ├── main.js         ← Navigation, global helpers, data constants
│       ├── scanner.js      ← File scanning, presets, result rendering
│       ├── dashboard.js    ← Dashboard charts & continual learning viz
│       ├── chat.js         ← AI assistant logic
│       └── charts.js       ← Chart.js init, Malware Explorer, Threat Intel
│
├── backend/
│   ├── __init__.py
│   ├── main.py             ← FastAPI app, all routes
│   ├── database.py         ← SQLAlchemy engine + session
│   ├── models.py           ← ORM models (Users, Scans, ChatLogs)
│   ├── schemas.py          ← Pydantic request/response schemas
│   ├── scanner.py          ← Classification engine (Python port of JS logic)
│   └── chat.py             ← AI assistant (KB → OpenAI → Claude → fallback)
│
├── database/
│   └── sentinel.db         ← SQLite database (auto-created on first run)
│
├── requirements.txt
├── run.py                  ← Start server: python run.py --reload
├── .env.example            ← Copy to .env and fill in API keys
└── README.md
```

---

## Quick Start

### 1. Install dependencies

```bash
cd webpage
pip install -r requirements.txt
```

### 2. Configure environment (optional)

```bash
cp .env.example .env
# Edit .env to add OPENAI_API_KEY or ANTHROPIC_API_KEY if desired
```

### 3. Run the server

```bash
python run.py --reload
```

Or using uvicorn directly:

```bash
uvicorn backend.main:app --reload --port 8000
```

### 4. Open the app

Visit **[http://127.0.0.1:8000](http://127.0.0.1:8000)** in your browser.

Interactive API docs: **[http://127.0.0.1:8000/api/docs](http://127.0.0.1:8000/api/docs)**

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/scan` | Classify a file from PE feature metadata |
| `GET`  | `/api/scans` | Retrieve paginated scan history |
| `POST` | `/api/chat` | AI security assistant |
| `GET`  | `/api/families` | List all 20 malware families |
| `GET`  | `/health` | Liveness probe |
| `GET`  | `/api/docs` | Swagger UI |

### Example — POST /api/scan

```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "filename": "sample.exe",
    "file_size": 45056,
    "entropy": 7.2,
    "imports_count": 52,
    "sections_count": 7,
    "api_calls": 284,
    "strings_count": 85,
    "strategy": "perclass"
  }'
```

Response:
```json
{
  "verdict": "Malware Detected",
  "confidence": 94.0,
  "risk_level": "Critical",
  "risk_score": 87.0,
  "threat_family": "Trojan / RAT",
  "sha256": "d4e5f6...",
  "explanation": "The feature profile strongly matches known malware patterns...",
  "strategy": "perclass",
  "model_accuracy": 30.9
}
```

---

## Database Schema

| Table | Key Columns |
|-------|-------------|
| `users` | id, email, created_at |
| `scans` | id, filename, sha256, entropy, api_calls, imports_count, sections_count, strings_count, file_size, verdict, confidence, risk_score, threat_family, strategy, explanation, created_at |
| `chat_logs` | id, message, response, created_at |

---

## Technology Stack

| Layer | Technology |
|-------|------------|
| Frontend | HTML5, Vanilla CSS, Vanilla JS (ES2020 modules) |
| Charts | Chart.js 4.4 |
| Backend | Python 3.10+, FastAPI |
| Database | SQLite + SQLAlchemy ORM |
| AI Chat | Local KB → OpenAI → Anthropic Claude |
| Server | Uvicorn (ASGI) |
