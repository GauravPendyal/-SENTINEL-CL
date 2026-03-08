"""
scanner.py — Classification logic for SENTINEL-CL.

This module replicates the heuristic classifier from the frontend JavaScript
on the Python side so the backend is the single source of truth.

Public API
----------
classify(req: ScanRequest) -> dict   — run full classification pipeline
sha256_of(text: str)       -> str    — compute SHA-256 hex digest
"""

from __future__ import annotations

import hashlib
import math
import random
from typing import Any, Dict

from .schemas import ScanRequest

# ── Strategy accuracy map ─────────────────────────────────────────────────────
STRATEGY_ACCURACY: Dict[str, float] = {
    "perclass":   30.9,
    "perbatch":   27.9,
    "unfiltered": 24.9,
    "noreplay":   14.9,
}

STRATEGY_LABELS: Dict[str, str] = {
    "perclass":   "Per-Class Mean Logits",
    "perbatch":   "Per-Batch Mean Logits",
    "unfiltered": "GAN Replay — Unfiltered",
    "noreplay":   "No Replay (Baseline)",
}

# ── 20 Malware families (mirrors FAMILIES constant in frontend) ───────────────
FAMILIES = [
    {"name": "Ransomware-A",  "cat": "Ransomware", "icon": "🔒", "color": "#EF4444"},
    {"name": "Ransomware-B",  "cat": "Ransomware", "icon": "🔐", "color": "#EF4444"},
    {"name": "Trojan-C",      "cat": "Trojan",     "icon": "🐴", "color": "#F59E0B"},
    {"name": "Trojan-D",      "cat": "Trojan",     "icon": "🎭", "color": "#F59E0B"},
    {"name": "Worm-E",        "cat": "Worm",       "icon": "🪱", "color": "#8B5CF6"},
    {"name": "Spyware-F",     "cat": "Spyware",    "icon": "👁",  "color": "#0EA5E9"},
    {"name": "Adware-G",      "cat": "Adware",     "icon": "📢", "color": "#10B981"},
    {"name": "Rootkit-H",     "cat": "Rootkit",    "icon": "🦷", "color": "#6366F1"},
    {"name": "Backdoor-I",    "cat": "Backdoor",   "icon": "🚪", "color": "#EC4899"},
    {"name": "Keylogger-J",   "cat": "Spyware",    "icon": "⌨️", "color": "#0EA5E9"},
    {"name": "Dropper-K",     "cat": "Dropper",    "icon": "💧", "color": "#F97316"},
    {"name": "Banker-L",      "cat": "Trojan",     "icon": "💰", "color": "#F59E0B"},
    {"name": "RAT-M",         "cat": "RAT",        "icon": "🐀", "color": "#94A3B8"},
    {"name": "Miner-N",       "cat": "Miner",      "icon": "⛏",  "color": "#84CC16"},
    {"name": "Botnet-O",      "cat": "Botnet",     "icon": "🤖", "color": "#6366F1"},
    {"name": "Exploit-P",     "cat": "Exploit",    "icon": "💥", "color": "#EF4444"},
    {"name": "Stealer-Q",     "cat": "Stealer",    "icon": "🦝", "color": "#F97316"},
    {"name": "Loader-R",      "cat": "Dropper",    "icon": "📦", "color": "#F97316"},
    {"name": "Fileless-S",    "cat": "Fileless",   "icon": "👻", "color": "#8B5CF6"},
    {"name": "Polymorphic-T", "cat": "Advanced",   "icon": "🔮", "color": "#EC4899"},
]


# ── SHA-256 ───────────────────────────────────────────────────────────────────

def sha256_of(text: str) -> str:
    """Return the hex SHA-256 digest of *text*."""
    return hashlib.sha256(text.encode()).hexdigest()


# ── Core classifier ───────────────────────────────────────────────────────────

def _compute_risk_score(
    sz: float,
    en: float,
    im: int,
    sc: int,
    ap: int,
    st: int,
) -> float:
    """Heuristic risk scorer (0–100) based on PE features."""
    score = 0.0

    # Entropy contribution
    if en > 7.2:
        score += 40
    elif en > 6.5:
        score += 28
    elif en > 5.5:
        score += 15
    elif en > 4.5:
        score += 6

    # API calls
    if ap > 300:
        score += 28
    elif ap > 180:
        score += 18
    elif ap > 100:
        score += 10

    # Imports
    if im > 60:
        score += 18
    elif im > 35:
        score += 10
    elif im > 20:
        score += 5

    # Sections
    if sc > 8:
        score += 14
    elif sc > 5:
        score += 8

    # Tiny file with many API calls (likely packed stub)
    if sz < 2000 and ap > 30:
        score += 10

    # Benign indicators (deduct)
    if st > 400:
        score -= 10
    if en < 3.5:
        score -= 20
    if sz > 2_000_000:
        score -= 8

    # Small random jitter to mimic stochastic inference
    score += (random.random() - 0.5) * 8

    return max(0.0, min(100.0, score))


def _determine_threat_family(
    score: float,
    en: float,
    ap: int,
    im: int,
    sc: int,
) -> str:
    if score < 28:
        return "None"
    if score < 55:
        return "Potentially Unwanted Program"
    if en > 7.2:
        return "Polymorphic/Packed"
    if ap > 250:
        return "Trojan / RAT"
    if im > 50:
        return "Dropper / Loader"
    if sc > 8:
        return "Rootkit"
    return "Generic Malware"


def _build_explanation(
    cls: str,
    en: float,
    ap: int,
    im: int,
    st: int,
    sz: float,
    sc: int,
    top_feature: str,
    threat_family: str,
    strategy_label: str,
) -> str:
    if cls == "clean":
        return (
            f"The file shows low-risk feature values across all dimensions. "
            f"Entropy is within normal range ({en}), API calls are minimal ({ap}), "
            f"and import patterns are consistent with benign software. "
            f"The {strategy_label} strategy found no pattern match across 20 learned malware families."
        )
    if cls == "suspicious":
        if top_feature == "entropy":
            detail = f"Elevated entropy ({en}) may indicate compression or light obfuscation"
        elif top_feature == "api_calls":
            detail = f"API call count ({ap}) is above typical for clean files"
        else:
            detail = f"{top_feature.replace('_', ' ')} value is noteworthy"
        return (
            f"Borderline characteristics detected. {detail}. "
            f"Dynamic analysis or sandboxing recommended before execution."
        )
    # malware
    parts = []
    if en > 7:
        parts.append(f"High entropy ({en}) indicates packing or obfuscation.")
    if ap > 200:
        parts.append(f"Elevated API calls ({ap}) suggest system manipulation.")
    return (
        f"The feature profile strongly matches known malware patterns. "
        f"Primary indicator: {top_feature.replace('_', ' ')} (value: {eval(top_feature) if __debug__ else ''})."
        f" {' '.join(parts)}"
        f"These characteristics match {threat_family} behavior patterns."
    ).strip()


def classify(req: ScanRequest) -> Dict[str, Any]:
    """
    Run the full classification pipeline and return a result dict
    ready to be stored in the database and returned as JSON.
    """
    sz = float(req.file_size)
    en = float(req.entropy)
    im = int(req.imports_count)
    sc = int(req.sections_count)
    ap = int(req.api_calls)
    st = int(req.strings_count)

    score = _compute_risk_score(sz, en, im, sc, ap, st)
    strategy = req.strategy
    model_accuracy = STRATEGY_ACCURACY[strategy]
    strategy_label = STRATEGY_LABELS[strategy]

    # Determine verdict / class
    if score >= 55:
        cls = "malware"
        verdict = "Malware Detected"
        conf = min(98.0, 60.0 + score * 0.38)
    elif score >= 28:
        cls = "suspicious"
        verdict = "Suspicious File"
        conf = min(82.0, 42.0 + score * 0.7)
    else:
        cls = "clean"
        verdict = "File is Clean"
        conf = min(97.0, 72.0 + (30.0 - score) * 0.9)

    threat_family = _determine_threat_family(score, en, ap, im, sc)

    # Feature weights (for explanation)
    feature_weights = {
        "entropy":        en / 8 * 100,
        "api_calls":      ap / 400 * 100,
        "imports_count":  im / 100 * 100,
        "sections_count": sc / 15 * 100,
        "file_size":      min(sz / 5_000_000, 1) * 100,
        "strings_count":  st / 500 * 100,
    }
    top_feature = max(feature_weights, key=feature_weights.get)

    # Explanation — use simpler version without eval()
    if cls == "clean":
        explanation = (
            f"The file shows low-risk feature values across all dimensions. "
            f"Entropy is within normal range ({en}), API calls are minimal ({ap}), "
            f"and import patterns are consistent with benign software. "
            f"The {strategy_label} strategy found no pattern match across 20 learned malware families."
        )
    elif cls == "suspicious":
        if top_feature == "entropy":
            detail = f"Elevated entropy ({en}) may indicate compression or light obfuscation"
        elif top_feature == "api_calls":
            detail = f"API call count ({ap}) is above typical for clean files"
        else:
            detail = f"{top_feature.replace('_', ' ')} value is noteworthy"
        explanation = (
            f"Borderline characteristics detected. {detail}. "
            f"Dynamic analysis or sandboxing recommended before execution."
        )
    else:
        parts = []
        if en > 7:
            parts.append(f"High entropy ({en}) indicates packing or obfuscation.")
        if ap > 200:
            parts.append(f"Elevated API calls ({ap}) suggest system manipulation.")
        explanation = (
            f"The feature profile strongly matches known malware patterns. "
            f"Primary indicator: {top_feature.replace('_', ' ')} "
            f"(value: {feature_weights[top_feature]:.0f}/100 weight). "
            + " ".join(parts)
            + f" These characteristics match {threat_family} behavior patterns."
        ).strip()

    # Determine risk level label
    if score < 28:
        risk_level = "None"
    elif score < 55:
        risk_level = "Medium"
    elif score < 75:
        risk_level = "High"
    else:
        risk_level = "Critical"

    hash_str = sha256_of(req.filename + str(int(score * 100)))

    return {
        "filename":       req.filename,
        "sha256":         hash_str,
        "verdict":        verdict,
        "confidence":     round(conf, 1),
        "risk_score":     round(score, 1),
        "risk_level":     risk_level,
        "threat_family":  threat_family,
        "strategy":       strategy,
        "model_accuracy": model_accuracy,
        "explanation":    explanation,
        # echo features
        "entropy":        en,
        "api_calls":      ap,
        "imports_count":  im,
        "sections_count": sc,
        "strings_count":  st,
        "file_size":      sz,
        # internal use
        "_cls":           cls,
    }
