"""
main.py — FastAPI application entry point for SENTINEL-CL.

Routes
------
POST /api/scan          Classify a file from feature metadata
GET  /api/scans         Return paginated scan history
POST /api/chat          AI assistant
GET  /api/families      List all 20 malware families
GET  /health            Liveness probe
GET  /*                 Serve frontend static files
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from .database import engine, get_db, Base
from . import models, schemas
from .scanner import classify, FAMILIES
from .chat import get_ai_response

# ── Create DB tables on startup ───────────────────────────────────────────────
# Ensure the database directory exists before creating the engine tables
DB_DIR = Path(__file__).resolve().parent.parent / "database"
DB_DIR.mkdir(parents=True, exist_ok=True)

Base.metadata.create_all(bind=engine)

# ── FastAPI app ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="SENTINEL-CL API",
    description="AI Malware Intelligence Platform — continual learning with GAN-based replay",
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

# ── CORS (allow any origin in dev; tighten in production) ────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Frontend static files ─────────────────────────────────────────────────────
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

if FRONTEND_DIR.exists():
    # Mount /css and /js sub-directories explicitly so relative hrefs work
    app.mount("/css", StaticFiles(directory=str(FRONTEND_DIR / "css")), name="css")
    app.mount("/js",  StaticFiles(directory=str(FRONTEND_DIR / "js")),  name="js")


# ════════════════════════════════════════════════════════════════════════════════
#   API ROUTES
# ════════════════════════════════════════════════════════════════════════════════

# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health", tags=["system"])
def health_check():
    """Liveness probe."""
    return {"status": "ok", "service": "SENTINEL-CL"}


# ── Scan ──────────────────────────────────────────────────────────────────────

@app.post(
    "/api/scan",
    response_model=schemas.ScanResponse,
    status_code=status.HTTP_200_OK,
    tags=["scanner"],
    summary="Classify a file from PE feature metadata",
)
def api_scan(req: schemas.ScanRequest, db: Session = Depends(get_db)):
    """
    Accept PE feature metadata, run the classification pipeline,
    persist the result, and return a full analysis report.
    """
    result = classify(req)

    # Persist to database
    scan = models.Scan(
        filename       = result["filename"],
        sha256         = result["sha256"],
        entropy        = result["entropy"],
        api_calls      = result["api_calls"],
        imports_count  = result["imports_count"],
        sections_count = result["sections_count"],
        strings_count  = result["strings_count"],
        file_size      = result["file_size"],
        verdict        = result["verdict"],
        confidence     = result["confidence"],
        risk_score     = result["risk_score"],
        threat_family  = result["threat_family"],
        strategy       = result["strategy"],
        explanation    = result["explanation"],
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Add DB-generated fields to result
    result["id"]         = scan.id
    result["created_at"] = scan.created_at

    # Remove internal key before serialising
    result.pop("_cls", None)

    return result


# ── Scan History ──────────────────────────────────────────────────────────────

@app.get(
    "/api/scans",
    response_model=List[schemas.ScanListItem],
    tags=["scanner"],
    summary="Return paginated scan history",
)
def api_scans(
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    """Retrieve the most recent scans, newest first."""
    scans = (
        db.query(models.Scan)
        .order_by(models.Scan.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return scans


# ── Chat ──────────────────────────────────────────────────────────────────────

@app.post(
    "/api/chat",
    response_model=schemas.ChatResponse,
    tags=["chat"],
    summary="AI security assistant",
)
async def api_chat(req: schemas.ChatRequest, db: Session = Depends(get_db)):
    """
    Send a message to the AI security assistant. Returns an AI response
    and persists the exchange in the chat_logs table.
    """
    if not req.message.strip():
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    response_text = await get_ai_response(req.message)

    # Persist conversation
    log = models.ChatLog(message=req.message, response=response_text)
    db.add(log)
    db.commit()

    return {"response": response_text}


# ── Families ─────────────────────────────────────────────────────────────────

@app.get(
    "/api/families",
    response_model=schemas.FamiliesResponse,
    tags=["intelligence"],
    summary="List all 20 malware families",
)
def api_families():
    """Return the full malware family dataset used for training and exploration."""
    enriched = [
        {
            "id":       i + 1,
            "name":     f["name"],
            "cat":      f["cat"],
            "icon":     f["icon"],
            "color":    f["color"],
            "desc":     _FAMILY_DESCS.get(f["name"], ""),
            "behavior": _FAMILY_BEHAVIORS.get(f["name"], ""),
            "example":  _FAMILY_EXAMPLES.get(f["name"], ""),
        }
        for i, f in enumerate(FAMILIES)
    ]
    return {"families": enriched}


# ── Serve index.html for all non-API, non-static routes ──────────────────────

@app.get("/{full_path:path}", include_in_schema=False)
def serve_frontend(full_path: str):
    """Catch-all route that serves the React/SPA index.html."""
    index = FRONTEND_DIR / "index.html"
    if index.exists():
        return FileResponse(str(index))
    raise HTTPException(status_code=404, detail="Frontend not found. Run from project root.")


# ════════════════════════════════════════════════════════════════════════════════
#   STATIC DATA — family metadata (keeps scanner.py lean)
# ════════════════════════════════════════════════════════════════════════════════

_FAMILY_DESCS = {
    "Ransomware-A":  "Encrypts user files and demands payment for decryption key.",
    "Ransomware-B":  "Advanced ransomware with double extortion capability.",
    "Trojan-C":      "Disguises as legitimate software to gain system access.",
    "Trojan-D":      "Banking trojan targeting financial credentials.",
    "Worm-E":        "Self-replicating malware that spreads across networks.",
    "Spyware-F":     "Silently monitors user activity and exfiltrates data.",
    "Adware-G":      "Displays unwanted ads and collects browsing data.",
    "Rootkit-H":     "Hides malicious processes and maintains persistent access.",
    "Backdoor-I":    "Provides unauthorized remote access to the system.",
    "Keylogger-J":   "Records keystrokes to steal passwords and sensitive data.",
    "Dropper-K":     "Installs other malware components on the system.",
    "Banker-L":      "Steals banking credentials and financial information.",
    "RAT-M":         "Remote Access Trojan giving full control to attacker.",
    "Miner-N":       "Uses system resources to mine cryptocurrency.",
    "Botnet-O":      "Enslaves machines for DDoS attacks or spam campaigns.",
    "Exploit-P":     "Exploits software vulnerabilities to execute code.",
    "Stealer-Q":     "Extracts credentials, cookies, and sensitive files.",
    "Loader-R":      "Downloads and executes additional malicious payloads.",
    "Fileless-S":    "Operates entirely in memory without writing to disk.",
    "Polymorphic-T": "Changes its code signature on each infection to evade detection.",
}

_FAMILY_BEHAVIORS = {
    "Ransomware-A":  "File encryption, ransom note creation, shadow copy deletion.",
    "Ransomware-B":  "Data exfiltration before encryption, C2 communication.",
    "Trojan-C":      "Hidden execution, backdoor installation, credential theft.",
    "Trojan-D":      "Browser injection, keylogging, form grabbing.",
    "Worm-E":        "Network scanning, self-propagation, exploit deployment.",
    "Spyware-F":     "Keylogging, screenshot capture, microphone access.",
    "Adware-G":      "Browser hijacking, popup generation, tracking.",
    "Rootkit-H":     "Kernel manipulation, process hiding, privilege escalation.",
    "Backdoor-I":    "Remote shell, file transfer, command execution.",
    "Keylogger-J":   "Input capture, clipboard monitoring, screenshot logging.",
    "Dropper-K":     "Payload decryption, installation, self-deletion.",
    "Banker-L":      "Web injection, transaction hijacking, OTP interception.",
    "RAT-M":         "Remote desktop, webcam access, file management.",
    "Miner-N":       "CPU/GPU hijacking, network throttling, persistence.",
    "Botnet-O":      "C2 registration, DDoS execution, spam relay.",
    "Exploit-P":     "Memory corruption, privilege escalation, shellcode injection.",
    "Stealer-Q":     "Browser data theft, crypto wallet extraction, FTP credentials.",
    "Loader-R":      "HTTP download, payload execution, anti-analysis.",
    "Fileless-S":    "PowerShell abuse, living-off-the-land, registry persistence.",
    "Polymorphic-T": "Code mutation, encryption layer rotation, signature evasion.",
}

_FAMILY_EXAMPLES = {
    "Ransomware-A":  "WannaCry, LockBit",
    "Ransomware-B":  "REvil, BlackCat",
    "Trojan-C":      "Emotet, Zeus",
    "Trojan-D":      "TrickBot, Dridex",
    "Worm-E":        "Conficker, Stuxnet",
    "Spyware-F":     "FinFisher, Pegasus",
    "Adware-G":      "Fireball, DollarRevenue",
    "Rootkit-H":     "TDSS, ZeroAccess",
    "Backdoor-I":    "NetCat, SubSeven",
    "Keylogger-J":   "Ardamax, Refog",
    "Dropper-K":     "TrojanDropper, Upatre",
    "Banker-L":      "Carbanak, Gozi",
    "RAT-M":         "DarkComet, NanoCore",
    "Miner-N":       "XMRig, WannaMine",
    "Botnet-O":      "Mirai, Necurs",
    "Exploit-P":     "EternalBlue, BlueKeep",
    "Stealer-Q":     "RedLine, Vidar",
    "Loader-R":      "Smoke Loader, GuLoader",
    "Fileless-S":    "PowerSploit, Cobalt Strike",
    "Polymorphic-T": "Storm Worm, Virut",
}
