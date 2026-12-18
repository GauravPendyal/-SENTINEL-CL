"""Configurable Threat Intelligence adapters with DB caching and provenance."""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List

import httpx
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.logging import get_logger
from ..models import ThreatIntelRecord

logger = get_logger("sentinel.integrations.ti")

# Built-in offline MITRE ATT&CK reference subset for deterministic technique enrichment
MITRE_ATTACK_REFERENCE: Dict[str, Dict[str, str]] = {
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1027/"},
    "T1027.002": {"name": "Software Packing", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1027/002/"},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "url": "https://attack.mitre.org/techniques/T1041/"},
    "T1055": {"name": "Process Injection", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1055/"},
    "T1056.001": {"name": "Keylogging", "tactic": "Collection", "url": "https://attack.mitre.org/techniques/T1056/001/"},
    "T1059.001": {"name": "PowerShell", "tactic": "Execution", "url": "https://attack.mitre.org/techniques/T1059/001/"},
    "T1071.001": {"name": "Web Protocols", "tactic": "Command and Control", "url": "https://attack.mitre.org/techniques/T1071/001/"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control", "url": "https://attack.mitre.org/techniques/T1105/"},
    "T1106": {"name": "Native API", "tactic": "Execution", "url": "https://attack.mitre.org/techniques/T1106/"},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact", "url": "https://attack.mitre.org/techniques/T1486/"},
    "T1547.001": {"name": "Registry Run Keys / Startup Folder", "tactic": "Persistence", "url": "https://attack.mitre.org/techniques/T1547/001/"},
    "T1622": {"name": "Debugger Evasion", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1622/"},
}


class ProviderRateBudget:
    """Simple per-provider per-minute outbound rate guard."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def try_consume(self, provider: str, max_per_min: int) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(provider, deque())
            while q and q[0] <= now - 60:
                q.popleft()
            if len(q) >= max_per_min:
                return False
            q.append(now)
            return True


_budget = ProviderRateBudget()


def get_provider_statuses() -> List[Dict[str, Any]]:
    """Report which threat intelligence providers are configured on the backend."""
    s = get_settings()
    return [
        {"provider": "virustotal", "configured": bool(s.virustotal_api_key), "requires_key": True, "rate_limit_per_min": 4},
        {"provider": "malwarebazaar", "configured": bool(s.malwarebazaar_api_key), "requires_key": True, "rate_limit_per_min": 20},
        {"provider": "urlhaus", "configured": bool(s.urlhaus_auth_key), "requires_key": True, "rate_limit_per_min": 20},
        {"provider": "abuseipdb", "configured": bool(s.abuseipdb_api_key), "requires_key": True, "rate_limit_per_min": 15},
        {"provider": "mitre_attack", "configured": True, "requires_key": False, "rate_limit_per_min": 60, "note": "Local reference catalog"},
    ]


def _save_cache(
    db: Session,
    indicator_type: str,
    indicator_value: str,
    provider: str,
    status: str,
    verdict: str | None,
    summary: str,
    raw_payload: Dict[str, Any] | None,
    provenance_url: str | None,
    ttl_seconds: int,
) -> ThreatIntelRecord:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=ttl_seconds)
    existing = (
        db.query(ThreatIntelRecord)
        .filter(
            ThreatIntelRecord.indicator_type == indicator_type,
            ThreatIntelRecord.indicator_value == indicator_value,
            ThreatIntelRecord.provider == provider,
        )
        .first()
    )
    payload_str = json.dumps(raw_payload)[:32000] if raw_payload is not None else None
    if existing:
        existing.status = status
        existing.verdict = verdict
        existing.summary = summary
        existing.raw_payload_json = payload_str
        existing.provenance_url = provenance_url
        existing.retrieved_at = now
        existing.expires_at = expires
        db.commit()
        db.refresh(existing)
        return existing

    rec = ThreatIntelRecord(
        indicator_type=indicator_type,
        indicator_value=indicator_value,
        provider=provider,
        status=status,
        verdict=verdict,
        summary=summary,
        raw_payload_json=payload_str,
        provenance_url=provenance_url,
        retrieved_at=now,
        expires_at=expires,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


async def lookup_indicator(
    db: Session,
    indicator_type: str,
    indicator_value: str,
    providers: List[str] | None = None,
) -> List[Dict[str, Any]]:
    """
    Query configured TI providers (with TTL cache, rate budgeting, and explicit provenance).
    Never fabricates data when providers are unconfigured or unreachable.
    """
    settings = get_settings()
    value = indicator_value.strip()
    itype = indicator_type.strip().lower()
    requested = providers or ["virustotal", "malwarebazaar", "urlhaus", "abuseipdb", "mitre_attack"]
    now = datetime.now(timezone.utc)
    results: List[Dict[str, Any]] = []

    for prov in requested:
        # Check cache first
        cached = (
            db.query(ThreatIntelRecord)
            .filter(
                ThreatIntelRecord.indicator_type == itype,
                ThreatIntelRecord.indicator_value == value,
                ThreatIntelRecord.provider == prov,
            )
            .first()
        )
        if cached and cached.expires_at:
            exp = cached.expires_at if cached.expires_at.tzinfo else cached.expires_at.replace(tzinfo=timezone.utc)
            if exp > now and cached.status == "ok":
                results.append(
                    {
                        "provider": prov,
                        "status": cached.status,
                        "verdict": cached.verdict,
                        "summary": cached.summary,
                        "provenance_url": cached.provenance_url,
                        "retrieved_at": cached.retrieved_at.isoformat() if cached.retrieved_at else None,
                        "cached": True,
                    }
                )
                continue

        if prov == "mitre_attack":
            key = value.upper()
            entry = MITRE_ATTACK_REFERENCE.get(key)
            if entry:
                rec = _save_cache(
                    db, itype, value, prov, "ok", "reference_technique",
                    f"{key}: {entry['name']} (Tactic: {entry['tactic']})",
                    entry, entry["url"], settings.ti_cache_ttl_seconds,
                )
                results.append(
                    {
                        "provider": prov,
                        "status": rec.status,
                        "verdict": rec.verdict,
                        "summary": rec.summary,
                        "provenance_url": rec.provenance_url,
                        "retrieved_at": rec.retrieved_at.isoformat() if rec.retrieved_at else None,
                        "cached": False,
                    }
                )
            else:
                results.append(
                    {
                        "provider": prov,
                        "status": "not_found",
                        "verdict": None,
                        "summary": "No matching technique in local MITRE ATT&CK reference subset.",
                        "provenance_url": "https://attack.mitre.org/",
                        "retrieved_at": now.isoformat(),
                        "cached": False,
                    }
                )
            continue

        # External providers require backend API keys
        key_map = {
            "virustotal": settings.virustotal_api_key,
            "malwarebazaar": settings.malwarebazaar_api_key,
            "urlhaus": settings.urlhaus_auth_key,
            "abuseipdb": settings.abuseipdb_api_key,
        }
        api_key = key_map.get(prov, "")
        if not api_key:
            results.append(
                {
                    "provider": prov,
                    "status": "unconfigured",
                    "verdict": None,
                    "summary": f"{prov} integration is not configured (missing API key on backend).",
                    "provenance_url": None,
                    "retrieved_at": now.isoformat(),
                    "cached": False,
                }
            )
            continue

        if not _budget.try_consume(prov, 4 if prov == "virustotal" else 15):
            results.append(
                {
                    "provider": prov,
                    "status": "rate_limited",
                    "verdict": None,
                    "summary": f"Local API rate limit reached for {prov}. Try again shortly.",
                    "provenance_url": None,
                    "retrieved_at": now.isoformat(),
                    "cached": False,
                }
            )
            continue

        out = await _query_external_provider(prov, itype, value, api_key)
        rec = _save_cache(
            db,
            itype,
            value,
            prov,
            out["status"],
            out.get("verdict"),
            out["summary"],
            out.get("raw"),
            out.get("url"),
            settings.ti_cache_ttl_seconds if out["status"] == "ok" else 120,
        )
        results.append(
            {
                "provider": prov,
                "status": rec.status,
                "verdict": rec.verdict,
                "summary": rec.summary,
                "provenance_url": rec.provenance_url,
                "retrieved_at": rec.retrieved_at.isoformat() if rec.retrieved_at else None,
                "cached": False,
            }
        )

    return results


async def _query_external_provider(provider: str, itype: str, value: str, api_key: str) -> Dict[str, Any]:
    """Execute sanitized outbound HTTP query against official threat intel APIs."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            if provider == "virustotal":
                ep = "files" if itype in {"sha256", "md5", "sha1"} else "ip_addresses" if itype == "ip" else "domains"
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/{ep}/{value}",
                    headers={"x-apikey": api_key},
                )
                if resp.status_code == 404:
                    return {"status": "not_found", "summary": "Not found on VirusTotal.", "url": f"https://www.virustotal.com/gui/search/{value}"}
                resp.raise_for_status()
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                total = sum(int(v) for v in stats.values()) if isinstance(stats, dict) else 0
                verdict = "malicious" if mal > 0 else "suspicious" if susp > 0 else "clean"
                return {
                    "status": "ok",
                    "verdict": verdict,
                    "summary": f"VirusTotal detections: {mal} malicious, {susp} suspicious out of {total} engines.",
                    "raw": {"last_analysis_stats": stats},
                    "url": f"https://www.virustotal.com/gui/search/{value}",
                }

            if provider == "malwarebazaar":
                resp = await client.post(
                    "https://mb-api.abuse.ch/api/v1/",
                    headers={"Auth-Key": api_key},
                    data={"query": "get_info", "hash": value},
                )
                resp.raise_for_status()
                data = resp.json()
                if data.get("query_status") != "ok":
                    return {"status": "not_found", "summary": f"MalwareBazaar: {data.get('query_status', 'not_found')}", "url": "https://bazaar.abuse.ch/"}
                entry = (data.get("data") or [{}])[0]
                sig = entry.get("signature") or "Unknown"
                return {
                    "status": "ok",
                    "verdict": "malicious",
                    "summary": f"MalwareBazaar match: signature={sig}, file_type={entry.get('file_type')}",
                    "raw": {"signature": sig, "tags": entry.get("tags", [])},
                    "url": f"https://bazaar.abuse.ch/sample/{value}/",
                }

            if provider == "urlhaus":
                field = "url" if itype == "url" else "host"
                ep = "url" if itype == "url" else "host"
                resp = await client.post(
                    f"https://urlhaus-api.abuse.ch/v1/{ep}/",
                    headers={"Auth-Key": api_key},
                    data={field: value},
                )
                resp.raise_for_status()
                data = resp.json()
                if data.get("query_status") != "ok":
                    return {"status": "not_found", "summary": f"URLhaus: {data.get('query_status', 'no_results')}", "url": "https://urlhaus.abuse.ch/"}
                return {
                    "status": "ok",
                    "verdict": "malicious",
                    "summary": f"URLhaus listed threat={data.get('threat', 'malware_download')}, status={data.get('url_status', 'unknown')}",
                    "raw": {"threat": data.get("threat"), "tags": data.get("tags")},
                    "url": data.get("urlhaus_reference") or "https://urlhaus.abuse.ch/",
                }

            if provider == "abuseipdb":
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": api_key, "Accept": "application/json"},
                    params={"ipAddress": value, "maxAgeInDays": "90"},
                )
                resp.raise_for_status()
                d = resp.json().get("data", {})
                score = int(d.get("abuseConfidenceScore", 0))
                verdict = "malicious" if score >= 50 else "suspicious" if score >= 15 else "clean"
                return {
                    "status": "ok",
                    "verdict": verdict,
                    "summary": f"AbuseIPDB confidence={score}%, reports={d.get('totalReports', 0)}, ISP={d.get('isp', 'unknown')}",
                    "raw": {"abuseConfidenceScore": score, "totalReports": d.get("totalReports")},
                    "url": f"https://www.abuseipdb.com/check/{value}",
                }
    except Exception as exc:
        logger.warning("Threat intel lookup failed", extra={"extra_fields": {"provider": provider, "err": type(exc).__name__}})
        return {"status": "error", "summary": f"Provider error ({type(exc).__name__}).", "url": None}

    return {"status": "error", "summary": "Unsupported provider.", "url": None}
