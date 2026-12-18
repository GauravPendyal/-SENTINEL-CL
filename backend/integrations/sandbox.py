"""Safe remote Cuckoo / CAPE Sandbox adapter (never executes malware on host)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List

import httpx
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.exceptions import SentinelError
from ..core.logging import get_logger
from ..models import ExtractedIndicator, Sample, SandboxSubmission, Scan
from ..security.validation import safe_storage_path

logger = get_logger("sentinel.integrations.sandbox")


def get_sandbox_status() -> Dict[str, Any]:
    """Return current sandbox integration availability without making unsafe assumptions."""
    s = get_settings()
    configured = bool(s.sandbox_enabled and s.sandbox_base_url)
    return {
        "enabled": s.sandbox_enabled,
        "configured": configured,
        "provider": s.sandbox_provider,
        "base_url_set": bool(s.sandbox_base_url),
        "status": "available" if configured else "unavailable",
        "message": (
            f"Remote {s.sandbox_provider.upper()} sandbox configured."
            if configured
            else "No remote sandbox configured (set SANDBOX_ENABLED=true and SANDBOX_BASE_URL to enable)."
        ),
    }


async def check_sandbox_health() -> Dict[str, Any]:
    """Verify remote sandbox reachability before allowing sample submission."""
    info = get_sandbox_status()
    if not info["configured"]:
        return info
    s = get_settings()
    headers = {"Authorization": f"Token {s.sandbox_api_token}"} if s.sandbox_api_token else {}
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            ep = "/apiv2/cuckoo/status/" if s.sandbox_provider == "cape" else "/cuckoo/status"
            resp = await client.get(f"{s.sandbox_base_url.rstrip('/')}{ep}", headers=headers)
            resp.raise_for_status()
            return {**info, "reachable": True, "remote_status": resp.json()}
    except Exception as exc:
        return {**info, "status": "unavailable", "reachable": False, "message": f"Sandbox unreachable: {type(exc).__name__}"}


async def submit_sample_to_sandbox(
    db: Session,
    scan_id: int,
    submitted_by: str,
) -> SandboxSubmission:
    """Explicitly submit a retained sample to an authorized remote Cuckoo/CAPE instance."""
    s = get_settings()
    if not s.sandbox_enabled or not s.sandbox_base_url:
        raise SentinelError(
            "Sandbox integration is unavailable. Configure SANDBOX_ENABLED=true and SANDBOX_BASE_URL.",
            status_code=503,
            code="sandbox_unavailable",
        )

    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise SentinelError("Scan not found.", status_code=404, code="scan_not_found")
    sample = db.query(Sample).filter(Sample.id == scan.sample_id).first() if scan.sample_id else None
    if not sample or not sample.storage_path:
        raise SentinelError(
            "Raw sample bytes are not retained on disk (RETAIN_UPLOADED_SAMPLES=false or metadata-only scan). Upload sample with retention enabled to submit to sandbox.",
            status_code=400,
            code="sample_bytes_unavailable",
        )

    safe_file = safe_storage_path(s.storage_dir, sample.storage_path)
    if not safe_file.exists():
        raise SentinelError("Retained sample file no longer exists on disk.", status_code=404, code="sample_missing")

    headers = {"Authorization": f"Token {s.sandbox_api_token}"} if s.sandbox_api_token else {}
    ep = "/apiv2/tasks/create/file/" if s.sandbox_provider == "cape" else "/tasks/create/file"
    url = f"{s.sandbox_base_url.rstrip('/')}{ep}"

    try:
        async with httpx.AsyncClient(timeout=float(s.sandbox_timeout_seconds)) as client:
            with safe_file.open("rb") as fh:
                resp = await client.post(url, headers=headers, files={"file": (sample.original_filename, fh)})
            resp.raise_for_status()
            payload = resp.json()
            task_id = str(payload.get("task_id") or payload.get("data", {}).get("task_ids", [""])[0])
            if not task_id:
                raise ValueError("Sandbox did not return a task ID")
    except Exception as exc:
        sub = SandboxSubmission(
            sample_id=sample.id,
            scan_id=scan.id,
            provider=s.sandbox_provider,
            status="failed",
            submitted_by=submitted_by,
            error_message=f"Submission failed: {type(exc).__name__}",
        )
        db.add(sub)
        db.commit()
        db.refresh(sub)
        raise SentinelError(f"Sandbox submission failed: {type(exc).__name__}", status_code=502, code="sandbox_submit_failed")

    sub = SandboxSubmission(
        sample_id=sample.id,
        scan_id=scan.id,
        provider=s.sandbox_provider,
        external_job_id=task_id,
        status="running",
        submitted_by=submitted_by,
    )
    db.add(sub)
    db.commit()
    db.refresh(sub)
    return sub


def normalize_sandbox_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize Cuckoo/CAPE JSON report into structured behavioral telemetry and IOCs."""
    behavior = report.get("behavior", {}) if isinstance(report, dict) else {}
    processes = [
        {"pid": p.get("pid"), "ppid": p.get("ppid"), "name": p.get("process_name"), "command_line": p.get("command_line")}
        for p in (behavior.get("processes") or [])[:50]
    ]
    summary = behavior.get("summary", {}) if isinstance(behavior, dict) else {}
    files = list((summary.get("files") or summary.get("write_files") or [])[:60])
    reg_keys = list((summary.get("keys") or summary.get("write_keys") or [])[:60])

    network = report.get("network", {}) if isinstance(report, dict) else {}
    domains = [d.get("domain") for d in (network.get("domains") or []) if isinstance(d, dict) and d.get("domain")][:40]
    hosts = [h for h in (network.get("hosts") or []) if isinstance(h, str)][:40]
    http_reqs = [
        {"method": r.get("method"), "uri": r.get("uri"), "host": r.get("host")}
        for r in (network.get("http") or []) if isinstance(r, dict)
    ][:30]

    return {
        "process_tree": processes,
        "file_modifications": files,
        "registry_modifications": reg_keys,
        "network_activity": {"domains": domains, "ips": hosts, "http": http_reqs},
        "behavioral_summary": {
            "process_count": len(processes),
            "files_touched": len(files),
            "registry_touched": len(reg_keys),
            "network_domains": len(domains),
            "network_ips": len(hosts),
        },
    }


async def poll_sandbox_submission(db: Session, submission_id: str) -> SandboxSubmission:
    """Poll remote sandbox job status and store normalized behavioral report when ready."""
    s = get_settings()
    sub = db.query(SandboxSubmission).filter(SandboxSubmission.id == submission_id).first()
    if not sub:
        raise SentinelError("Sandbox submission not found.", status_code=404, code="submission_not_found")
    if not s.sandbox_enabled or not s.sandbox_base_url:
        raise SentinelError("Sandbox integration is unavailable.", status_code=503, code="sandbox_unavailable")
    if sub.status in {"completed", "failed"}:
        return sub

    headers = {"Authorization": f"Token {s.sandbox_api_token}"} if s.sandbox_api_token else {}
    base = s.sandbox_base_url.rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            view_ep = f"/apiv2/tasks/status/{sub.external_job_id}/" if sub.provider == "cape" else f"/tasks/view/{sub.external_job_id}"
            r_status = await client.get(f"{base}{view_ep}", headers=headers)
            r_status.raise_for_status()
            st_data = r_status.json()
            remote_state = str(st_data.get("data") or st_data.get("task", {}).get("status") or "").lower()

            if remote_state in {"reported", "completed"}:
                rep_ep = f"/apiv2/tasks/get/report/{sub.external_job_id}/" if sub.provider == "cape" else f"/tasks/report/{sub.external_job_id}"
                r_rep = await client.get(f"{base}{rep_ep}", headers=headers)
                r_rep.raise_for_status()
                norm = normalize_sandbox_report(r_rep.json())
                sub.status = "completed"
                sub.completed_at = datetime.now(timezone.utc)
                sub.behavioral_summary_json = json.dumps(norm["behavioral_summary"])
                sub.process_tree_json = json.dumps(norm["process_tree"])
                sub.file_modifications_json = json.dumps(norm["file_modifications"])
                sub.registry_modifications_json = json.dumps(norm["registry_modifications"])
                sub.network_activity_json = json.dumps(norm["network_activity"])

                # Normalize dynamic IOCs into ExtractedIndicator
                if sub.scan_id:
                    for dom in norm["network_activity"]["domains"]:
                        db.add(ExtractedIndicator(sample_id=sub.sample_id, scan_id=sub.scan_id, indicator_type="domain", value=dom, category="sandbox_network", confidence=0.9, source=f"sandbox:{sub.provider}"))
                    for ip in norm["network_activity"]["ips"]:
                        db.add(ExtractedIndicator(sample_id=sub.sample_id, scan_id=sub.scan_id, indicator_type="ip", value=ip, category="sandbox_network", confidence=0.9, source=f"sandbox:{sub.provider}"))
                db.commit()
                db.refresh(sub)
            elif remote_state in {"failed", "failed_analysis"}:
                sub.status = "failed"
                sub.error_message = f"Remote sandbox reported status: {remote_state}"
                db.commit()
                db.refresh(sub)
    except Exception as exc:
        logger.warning("Sandbox poll error", extra={"extra_fields": {"sub_id": submission_id, "err": type(exc).__name__}})
        raise SentinelError(f"Failed to poll sandbox: {type(exc).__name__}", status_code=502, code="sandbox_poll_failed")

    return sub
