"""API integration, RBAC, security validation, TI/sandbox, hunting, and reporting tests."""

from __future__ import annotations

import io
from pathlib import Path

from backend.security.validation import safe_storage_path
from backend.tests.conftest import build_minimal_pe


def _register_and_headers(client, email: str, password: str = "StrongPass123!") -> dict[str, str]:
    resp = client.post("/api/auth/register", json={"email": email, "password": password})
    assert resp.status_code == 201, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_security_headers_and_unauthorized_access(isolated_env):
    c = isolated_env
    # Public health endpoint works and carries security headers
    h = c.get("/health")
    assert h.status_code == 200
    assert h.headers.get("X-Content-Type-Options") == "nosniff"
    assert h.headers.get("X-Frame-Options") == "DENY"

    # Protected endpoints must reject unauthenticated requests
    assert c.get("/api/scans").status_code == 401
    assert c.post("/api/scan", json={"filename": "a.exe"}).status_code == 401
    assert c.get("/api/overview").status_code == 401
    assert c.get("/api/settings/audit-logs").status_code == 401


def test_rbac_enforcement(isolated_env):
    c = isolated_env
    # First registered user is admin
    admin_hdrs = _register_and_headers(c, "admin@sentinel.local")
    # Second user is analyst
    analyst_hdrs = _register_and_headers(c, "analyst@sentinel.local")

    # Analyst cannot access admin-only audit logs
    assert c.get("/api/settings/audit-logs", headers=analyst_hdrs).status_code == 403
    assert c.get("/api/settings/audit-logs", headers=admin_hdrs).status_code == 200

    # Downgrade analyst to viewer and verify scan/train are forbidden
    users = c.get("/api/auth/users", headers=admin_hdrs).json()
    analyst_id = [u["id"] for u in users if u["email"] == "analyst@sentinel.local"][0]
    c.patch(f"/api/auth/users/{analyst_id}/role", json={"role": "viewer"}, headers=admin_hdrs)

    assert c.post("/api/scan", json={"filename": "x.exe"}, headers=analyst_hdrs).status_code == 403
    assert c.get("/api/scans", headers=analyst_hdrs).status_code == 200


def test_upload_validation_and_path_traversal_guard(isolated_env, tmp_path: Path):
    c = isolated_env
    hdrs = _register_and_headers(c, "sec@sentinel.local")

    # Empty upload rejected
    r_empty = c.post(
        "/api/scans/upload",
        files={"file": ("empty.exe", b"", "application/octet-stream")},
        headers=hdrs,
    )
    assert r_empty.status_code == 400

    # Unsupported extension rejected
    r_ext = c.post(
        "/api/scans/upload",
        files={"file": ("payload.xyz", b"hello", "application/octet-stream")},
        headers=hdrs,
    )
    assert r_ext.status_code == 415

    # Unsupported MIME rejected
    r_mime = c.post(
        "/api/scans/upload",
        files={"file": ("sample.exe", b"MZ123", "text/html")},
        headers=hdrs,
    )
    assert r_mime.status_code == 415

    # Path traversal guard
    try:
        safe_storage_path(tmp_path, "../../etc/passwd")
        assert False, "Expected path traversal SentinelError"
    except Exception as exc:
        assert "traversal" in str(exc).lower() or "invalid" in str(exc).lower()


def test_end_to_end_pe_upload_ml_train_hunting_graph_reports_and_chat(isolated_env):
    c = isolated_env
    hdrs = _register_and_headers(c, "lead@sentinel.local")

    # 1. Heuristic PE upload when no ML model trained yet
    pe_bytes = build_minimal_pe(b"http://evil-c2.example.com/beacon\x00HKLM\\Software\\Run\\Persist\x00")
    up1 = c.post(
        "/api/scans/upload",
        files={"file": ("../../evil_sample.exe", io.BytesIO(pe_bytes), "application/octet-stream")},
        data={"analysis_mode": "auto"},
        headers=hdrs,
    )
    assert up1.status_code == 200, up1.text
    d1 = up1.json()
    assert d1["filename"] == "evil_sample.exe"  # path stripped safely
    assert d1["analysis_mode"] == "heuristic"
    assert d1["is_pe"] is True
    assert d1["pe_valid"] is True
    assert len(d1["sha256"]) == 64

    # 2. Train and activate ML model, then run ML inference on same PE
    tr = c.post("/api/ml/train", json={"seed": 42, "n_samples": 600, "activate": True}, headers=hdrs)
    assert tr.status_code == 200, tr.text
    assert tr.json()["is_active"] is True

    up2 = c.post(
        "/api/scans/upload",
        files={"file": ("evil_sample.exe", io.BytesIO(pe_bytes), "application/octet-stream")},
        data={"analysis_mode": "ml_inference"},
        headers=hdrs,
    )
    assert up2.status_code == 200, up2.text
    d2 = up2.json()
    assert d2["analysis_mode"] == "ml_inference"
    assert d2["sha256"] == d1["sha256"]  # identical bytes -> identical real SHA-256
    assert d2["calibrated_probabilities"] is not None

    # 3. Threat Hunting & Investigation Cases
    hunt = c.get(f"/api/hunting/search?sha256={d2['sha256'][:12]}", headers=hdrs)
    assert hunt.status_code == 200
    assert hunt.json()["total"] >= 2

    case_r = c.post(
        "/api/cases",
        json={"title": "C2 Beacon Investigation", "severity": "high", "sample_ids": [d2["sample_id"]]},
        headers=hdrs,
    )
    assert case_r.status_code == 201
    case_id = case_r.json()["id"]
    note_r = c.post(f"/api/cases/{case_id}/notes", json={"content": "Confirmed HTTP IOC in .text", "scan_id": d2["id"]}, headers=hdrs)
    assert note_r.status_code == 201

    # 4. Threat Relationship Graph
    gr = c.get("/api/graph", headers=hdrs)
    assert gr.status_code == 200
    assert gr.json()["total_edges"] >= 1

    # 5. Threat Intel & Sandbox unconfigured states
    ti = c.post("/api/intel/lookup", json={"indicator_type": "mitre_technique", "indicator_value": "T1055"}, headers=hdrs)
    assert ti.status_code == 200
    statuses = {r["provider"]: r["status"] for r in ti.json()["results"]}
    assert statuses["mitre_attack"] == "ok"
    assert statuses["virustotal"] == "unconfigured"

    sb_status = c.get("/api/sandbox/status", headers=hdrs)
    assert sb_status.status_code == 200
    assert sb_status.json()["status"] == "unavailable"
    sb_sub = c.post("/api/sandbox/submit", json={"scan_id": d2["id"]}, headers=hdrs)
    assert sb_sub.status_code == 503

    # 6. Reports (JSON + PDF)
    rep_json = c.get(f"/api/reports/{d2['id']}/json", headers=hdrs)
    assert rep_json.status_code == 200
    assert rep_json.json()["hashes"]["sha256"] == d2["sha256"]

    rep_pdf = c.get(f"/api/reports/{d2['id']}/pdf", headers=hdrs)
    assert rep_pdf.status_code == 200
    assert rep_pdf.content.startswith(b"%PDF-")

    # 7. Context-aware AI Assistant (verify bug fix: 'gan' no longer hijacked by 'continual')
    ch1 = c.post("/api/chat", json={"message": "Explain GAN replay"}, headers=hdrs)
    assert ch1.status_code == 200
    assert "Generator" in ch1.json()["response"]

    ch2 = c.post("/api/chat", json={"message": "Summarize this sample", "scan_id": d2["id"]}, headers=hdrs)
    assert ch2.status_code == 200
    assert "evil_sample.exe" in ch2.json()["response"]

    # 8. Continual Learning Observatory API
    cl_run = c.post(
        "/api/continual/run",
        json={
            "name": "API CL Test",
            "strategies": ["noreplay", "gan_perclass"],
            "num_classes": 6,
            "base_classes": 3,
            "samples_per_class": 36,
            "epochs_per_task": 3,
            "replay_samples_per_class": 8,
            "seed": 11,
        },
        headers=hdrs,
    )
    assert cl_run.status_code == 200, cl_run.text
    exp_data = cl_run.json()
    assert len(exp_data["runs"]) == 2
    assert c.get(f"/api/continual/experiments/{exp_data['id']}", headers=hdrs).status_code == 200


def test_oversized_malformed_pe_secret_exposure_and_sandbox_normalization(isolated_env, monkeypatch):
    from backend.core.config import get_settings
    from backend.integrations.sandbox import normalize_sandbox_report
    from backend.security.rate_limit import rate_limiter

    c = isolated_env
    hdrs = _register_and_headers(c, "ops@sentinel.local")

    # Secret exposure check: /api/settings/config must never expose actual API key values
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "super-secret-vt-key-12345")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-openai-99999")
    get_settings.cache_clear()

    cfg = c.get("/api/settings/config", headers=hdrs)
    assert cfg.status_code == 200
    assert "super-secret-vt-key-12345" not in cfg.text
    assert "sk-secret-openai-99999" not in cfg.text
    assert cfg.json()["openai_configured"] is True

    # Oversized upload check (set max to 1 MB)
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    get_settings.cache_clear()
    too_big = b"MZ" + b"\x00" * (1024 * 1024 + 64)
    r_big = c.post(
        "/api/scans/upload",
        files={"file": ("huge.exe", io.BytesIO(too_big), "application/octet-stream")},
        headers=hdrs,
    )
    assert r_big.status_code == 413

    # Malformed PE upload returns explicit warning / pe_valid=False without crash or random values
    bad_pe = b"MZ" + b"\x41" * 256
    r_bad = c.post(
        "/api/scans/upload",
        files={"file": ("corrupt.exe", io.BytesIO(bad_pe), "application/octet-stream")},
        headers=hdrs,
    )
    assert r_bad.status_code == 200
    assert r_bad.json()["pe_valid"] is False
    assert r_bad.json()["is_pe"] is True

    # Sandbox report normalization
    norm = normalize_sandbox_report({
        "behavior": {
            "processes": [{"pid": 100, "ppid": 4, "process_name": "drop.exe", "command_line": "drop.exe -s"}],
            "summary": {"files": ["C:\\Temp\\x.dll"], "keys": ["HKCU\\Run\\Test"]},
        },
        "network": {"domains": [{"domain": "bad.example.net"}], "hosts": ["203.0.113.5"]},
    })
    assert norm["behavioral_summary"]["process_count"] == 1
    assert "bad.example.net" in norm["network_activity"]["domains"]

    # Rate limit check
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "10")
    get_settings.cache_clear()
    rate_limiter.reset()
    hit_429 = False
    for _ in range(15):
        resp = c.get("/api/scans", headers=hdrs)
        if resp.status_code == 429:
            hit_429 = True
            break
    assert hit_429 is True

