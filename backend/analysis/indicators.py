"""Deterministic IOC extraction and MITRE ATT&CK mapping from static evidence."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List

URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,200}")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|info|biz|top|xyz|tk|cc|pw|onion)\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REG_RE = re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[A-Za-z0-9_\\.-]{4,180}", re.IGNORECASE)
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:Users|Windows|ProgramData|Temp|AppData)\\[A-Za-z0-9_\\. -]{3,160}", re.IGNORECASE)

BENIGN_NOISE_DOMAINS = {
    "microsoft.com", "schemas.microsoft.com", "www.w3.org", "crl.microsoft.com",
    "ocsp.digicert.com", "github.com",
}

API_CATEGORY_MITRE: Dict[str, List[Dict[str, str]]] = {
    "memory_injection": [
        {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion / Privilege Escalation"},
    ],
    "process_execution": [
        {"id": "T1106", "name": "Native API", "tactic": "Execution"},
    ],
    "persistence_registry": [
        {"id": "T1547.001", "name": "Registry Run Keys / Startup Folder", "tactic": "Persistence"},
    ],
    "network_c2": [
        {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"},
    ],
    "crypto_ransom": [
        {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact"},
    ],
    "evasion_anti_analysis": [
        {"id": "T1622", "name": "Debugger Evasion", "tactic": "Defense Evasion"},
    ],
    "discovery_spyware": [
        {"id": "T1056.001", "name": "Input Capture: Keylogging", "tactic": "Collection"},
    ],
}


def extract_indicators_and_mitre(pe_meta: Dict[str, Any]) -> Dict[str, Any]:
    """Extract IOCs from extracted strings and map suspicious PE traits to MITRE ATT&CK."""
    strings: List[str] = pe_meta.get("strings_sample") or []
    joined = "\n".join(strings)

    indicators: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(itype: str, val: str, category: str, confidence: float = 0.8) -> None:
        cleaned = val.strip()[:450]
        if not cleaned or (itype, cleaned) in seen:
            return
        seen.add((itype, cleaned))
        indicators.append(
            {
                "indicator_type": itype,
                "value": cleaned,
                "category": category,
                "confidence": confidence,
                "source": "static_analysis",
            }
        )

    for m in URL_RE.findall(joined)[:40]:
        _add("url", m, "network", 0.85)

    for m in DOMAIN_RE.findall(joined)[:40]:
        low = m.lower()
        if low not in BENIGN_NOISE_DOMAINS:
            _add("domain", low, "network", 0.7)

    for m in IP_RE.findall(joined)[:40]:
        try:
            ip_obj = ipaddress.ip_address(m)
            if not (ip_obj.is_loopback or ip_obj.is_unspecified or m.startswith("0.") or m.startswith("255.")):
                _add("ip", m, "network", 0.75)
        except ValueError:
            continue

    for m in REG_RE.findall(joined)[:30]:
        _add("registry_key", m, "persistence", 0.8)

    for m in WIN_PATH_RE.findall(joined)[:30]:
        _add("file_path", m, "filesystem", 0.7)

    suspicious_apis: Dict[str, List[str]] = pe_meta.get("suspicious_apis") or {}
    mitre_techniques: List[Dict[str, str]] = []
    seen_mitre: set[str] = set()

    for cat, apis in suspicious_apis.items():
        for api in apis[:15]:
            _add("api", api, cat, 0.9)
        for tech in API_CATEGORY_MITRE.get(cat, []):
            if tech["id"] not in seen_mitre:
                seen_mitre.add(tech["id"])
                mitre_techniques.append({**tech, "evidence": f"Suspicious APIs ({cat}): {', '.join(apis[:4])}"})
                _add("mitre_technique", f"{tech['id']} - {tech['name']}", tech["tactic"], 0.75)

    if pe_meta.get("packed_section_count", 0) > 0 or pe_meta.get("entropy", 0.0) >= 7.2:
        tech_id = "T1027.002"
        if tech_id not in seen_mitre:
            seen_mitre.add(tech_id)
            mitre_techniques.append(
                {
                    "id": tech_id,
                    "name": "Software Packing",
                    "tactic": "Defense Evasion",
                    "evidence": f"High entropy ({pe_meta.get('entropy')}) / packed sections ({pe_meta.get('packed_section_count', 0)})",
                }
            )
            _add("mitre_technique", f"{tech_id} - Software Packing", "Defense Evasion", 0.8)

    return {
        "indicators": indicators,
        "mitre_techniques": mitre_techniques,
    }
