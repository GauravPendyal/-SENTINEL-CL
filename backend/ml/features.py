"""Canonical feature vector definition and validation for static PE analysis."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Tuple

import numpy as np

FEATURE_SCHEMA_VERSION = "v1"

FEATURE_NAMES: List[str] = [
    "file_size",
    "entropy",
    "imports_count",
    "sections_count",
    "api_calls",
    "strings_count",
    "max_section_entropy",
    "rwx_sections_count",
    "packed_section_count",
    "suspicious_api_total",
]

FEATURE_LABELS: Dict[str, str] = {
    "file_size": "File Size (bytes)",
    "entropy": "Overall Shannon Entropy",
    "imports_count": "Imported DLL Count",
    "sections_count": "PE Sections Count",
    "api_calls": "Imported API Functions",
    "strings_count": "Extracted Strings Count",
    "max_section_entropy": "Max Section Entropy",
    "rwx_sections_count": "RWX Sections Count",
    "packed_section_count": "High-Entropy Sections (>=7.0)",
    "suspicious_api_total": "Suspicious API Indicators",
}


def extract_feature_dict(raw: Dict[str, Any]) -> Tuple[Dict[str, float], List[str]]:
    """Build and validate a canonical feature dict from PE metadata or manual features."""
    notes: List[str] = []

    file_size = float(raw.get("file_size", 0) or 0)
    entropy = float(raw.get("entropy", 0.0) or 0.0)
    imports_count = float(raw.get("imports_count", 0) or 0)
    sections_count = float(raw.get("sections_count", 0) or 0)
    api_calls = float(raw.get("api_calls", 0) or 0)
    strings_count = float(raw.get("strings_count", 0) or 0)

    if "max_section_entropy" in raw and raw["max_section_entropy"] is not None:
        max_section_entropy = float(raw["max_section_entropy"])
    else:
        max_section_entropy = entropy
        notes.append("max_section_entropy defaulted to overall entropy (metadata-only input)")

    rwx_sections_count = float(raw.get("rwx_sections_count", 0) or 0)
    packed_section_count = float(raw.get("packed_section_count", 0) or 0)
    suspicious_api_total = float(raw.get("suspicious_api_total", 0) or 0)

    features = {
        "file_size": file_size,
        "entropy": entropy,
        "imports_count": imports_count,
        "sections_count": sections_count,
        "api_calls": api_calls,
        "strings_count": strings_count,
        "max_section_entropy": max_section_entropy,
        "rwx_sections_count": rwx_sections_count,
        "packed_section_count": packed_section_count,
        "suspicious_api_total": suspicious_api_total,
    }

    validate_features(features)
    return features, notes


def validate_features(features: Dict[str, float]) -> None:
    """Ensure all required features are finite and within physically valid bounds."""
    for name in FEATURE_NAMES:
        val = features.get(name)
        if val is None or not math.isfinite(float(val)):
            raise ValueError(f"Feature '{name}' must be a finite number.")
        if float(val) < 0:
            raise ValueError(f"Feature '{name}' cannot be negative.")
    if not (0.0 <= float(features["entropy"]) <= 8.0):
        raise ValueError("Feature 'entropy' must be between 0.0 and 8.0.")
    if not (0.0 <= float(features["max_section_entropy"]) <= 8.0):
        raise ValueError("Feature 'max_section_entropy' must be between 0.0 and 8.0.")


def features_to_array(features: Dict[str, float]) -> np.ndarray:
    """Convert canonical feature dict to ordered 2D numpy array (1, N)."""
    return np.array([[float(features[k]) for k in FEATURE_NAMES]], dtype=np.float64)
