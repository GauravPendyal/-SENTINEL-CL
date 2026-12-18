"""Mode A — Deterministic static heuristic assessment (never misrepresented as ML)."""

from __future__ import annotations

from typing import Any, Dict, List

from .features import FEATURE_LABELS


def evaluate_heuristic(
    features: Dict[str, float],
    pe_meta: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """
    Deterministic rule-based static risk assessment.
    Produces zero randomness and explicitly labels outputs as heuristic (non-ML).
    """
    sz = features["file_size"]
    en = features["entropy"]
    im = int(features["imports_count"])
    sc = int(features["sections_count"])
    ap = int(features["api_calls"])
    st = int(features["strings_count"])
    max_sec_en = features["max_section_entropy"]
    rwx = int(features["rwx_sections_count"])
    packed_sec = int(features["packed_section_count"])
    susp_api = int(features["suspicious_api_total"])

    contributions: List[Dict[str, Any]] = []
    score = 0.0

    def _add(feat: str, delta: float, reason: str) -> None:
        nonlocal score
        score += delta
        contributions.append(
            {
                "feature": feat,
                "label": FEATURE_LABELS.get(feat, feat),
                "value": features.get(feat, 0.0),
                "contribution": round(delta, 3),
                "direction": "risk_increasing" if delta > 0 else "risk_decreasing" if delta < 0 else "neutral",
                "reason": reason,
            }
        )

    # Entropy rules
    if en >= 7.2 or max_sec_en >= 7.4:
        _add("entropy", 34.0, f"High entropy ({en:.2f}, max section {max_sec_en:.2f}) indicates packing or encryption")
    elif en >= 6.5:
        _add("entropy", 20.0, f"Elevated entropy ({en:.2f}) suggests compression or obfuscation")
    elif en >= 5.5:
        _add("entropy", 8.0, f"Moderately elevated entropy ({en:.2f})")
    elif en < 3.5 and sz > 0:
        _add("entropy", -15.0, f"Low entropy ({en:.2f}) consistent with uncompressed benign data")

    # Suspicious API indicators (from real PE parsing)
    if susp_api >= 10:
        _add("suspicious_api_total", 26.0, f"{susp_api} high-risk Win32 API imports across sensitive categories")
    elif susp_api >= 4:
        _add("suspicious_api_total", 14.0, f"{susp_api} potentially sensitive Win32 API imports observed")

    # RWX / packed sections
    if rwx > 0:
        _add("rwx_sections_count", min(20.0, rwx * 10.0), f"{rwx} writable+executable (RWX) section(s) detected")
    if packed_sec > 0:
        _add("packed_section_count", min(15.0, packed_sec * 6.0), f"{packed_sec} section(s) with entropy >= 7.0")

    # API & import counts
    if ap > 300:
        _add("api_calls", 16.0, f"Large API import surface ({ap} calls)")
    elif ap > 180:
        _add("api_calls", 9.0, f"Elevated API import count ({ap} calls)")
    elif ap > 100:
        _add("api_calls", 4.0, f"Moderate API import count ({ap} calls)")

    if im > 60:
        _add("imports_count", 10.0, f"High DLL import count ({im} DLLs)")
    elif im > 35:
        _add("imports_count", 5.0, f"Elevated DLL import count ({im} DLLs)")

    if sc > 8:
        _add("sections_count", 10.0, f"Unusual section count ({sc} sections)")
    elif sc > 5:
        _add("sections_count", 4.0, f"Above-average section count ({sc} sections)")

    # Tiny stub with dense imports
    if 0 < sz < 4096 and ap > 30:
        _add("file_size", 10.0, f"Small binary ({int(sz)} B) with high API count ({ap})")
    elif sz > 2_000_000:
        _add("file_size", -6.0, f"Large file size ({int(sz)} B) reduces small-dropper likelihood")

    if st > 400:
        _add("strings_count", -8.0, f"Rich readable string table ({st} strings)")
    elif 0 < st < 20 and sz > 16384:
        _add("strings_count", 8.0, f"Very few readable strings ({st}) relative to size may indicate obfuscation")

    if pe_meta and pe_meta.get("is_pe") and not pe_meta.get("pe_valid"):
        _add("sections_count", 15.0, "Malformed PE structure failed standard header parsing")

    risk_score = round(max(0.0, min(100.0, score)), 2)

    if risk_score >= 60.0:
        predicted_class = "malware"
        verdict = "Malware Detected"
        risk_level = "Critical" if risk_score >= 80.0 else "High"
    elif risk_score >= 30.0:
        predicted_class = "suspicious"
        verdict = "Suspicious File"
        risk_level = "Medium"
    else:
        predicted_class = "benign"
        verdict = "File is Clean"
        risk_level = "Low" if risk_score >= 10.0 else "None"

    # Family assignment ONLY when concrete heuristic evidence exists; otherwise Unknown / Unclassified
    threat_family = "None"
    if predicted_class != "benign":
        susp_map = (pe_meta or {}).get("suspicious_apis") or {}
        if susp_map.get("crypto_ransom") and (en >= 7.0 or packed_sec > 0):
            threat_family = "Ransomware-Suspected"
        elif susp_map.get("memory_injection") and susp_map.get("network_c2"):
            threat_family = "Trojan / RAT-Suspected"
        elif susp_map.get("discovery_spyware"):
            threat_family = "Spyware / Keylogger-Suspected"
        elif en >= 7.2 or packed_sec >= 2:
            threat_family = "Packed / Obfuscated Binary"
        else:
            threat_family = "Unknown / Unclassified"

    # Deterministic rule-strength index (clearly marked as heuristic score, not calibrated ML probability)
    confidence = round(min(92.0, 50.0 + abs(risk_score - 45.0) * 0.8), 2)
    uncertainty = round(max(0.08, 1.0 - (confidence / 100.0)), 4)

    # Sort contributions by absolute magnitude
    contributions.sort(key=lambda c: abs(c["contribution"]), reverse=True)

    evidence = [c["reason"] for c in contributions if c["contribution"] > 0]
    if not evidence:
        evidence = ["No high-risk static heuristic rules triggered."]

    limitations = [
        "Analysis executed in Mode A (deterministic static heuristic) — not a trained ML classifier.",
        "Heuristic confidence reflects rule strength, not statistically calibrated probability.",
        "Static analysis cannot observe runtime behavior, decrypted payloads, or dynamic C2 activity.",
    ]

    top_reason = contributions[0]["reason"] if contributions else "baseline static feature profile"
    explanation = (
        f"Static heuristic assessment scored {risk_score:.1f}/100 ({risk_level} risk). "
        f"Primary factor: {top_reason}. "
        f"Threat family classification: {threat_family}."
    )

    return {
        "analysis_mode": "heuristic",
        "model_version": "heuristic-rules-v2",
        "verdict": verdict,
        "predicted_class": predicted_class,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "uncertainty_score": uncertainty,
        "threat_family": threat_family,
        "calibrated_probabilities": None,
        "feature_contributions": contributions,
        "evidence": evidence,
        "limitations": limitations,
        "explanation": explanation,
    }
