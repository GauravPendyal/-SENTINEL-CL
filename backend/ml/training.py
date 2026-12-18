"""Reproducible ML training, probability calibration, and artifact persistence."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from ..core.config import get_settings
from .evaluation import evaluate_predictions
from .features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

SYNTHETIC_DATASET_VERSION = "synthetic_pe_benchmark_v1"

# Archetype statistical profiles (mean, std) over FEATURE_NAMES
# Explicitly documented as synthetic benchmark profiles for reproducible verification & training demos.
_CLASS_PROFILES: Dict[str, List[Tuple[str, float, List[float], List[float]]]] = {
    "benign": [
        ("benign", 1.0, [1_200_000, 4.6, 18, 4, 55, 360, 5.1, 0.0, 0.0, 0.6], [900_000, 0.8, 10, 1.2, 30, 140, 0.7, 0.1, 0.2, 0.9]),
    ],
    "suspicious": [
        ("Packed / PUP", 1.0, [180_000, 6.2, 32, 5.5, 135, 120, 6.6, 0.3, 0.8, 3.8], [140_000, 0.5, 11, 1.3, 45, 55, 0.5, 0.5, 0.7, 2.0]),
    ],
    "malware": [
        ("Ransomware", 0.22, [420_000, 7.35, 42, 6.5, 220, 75, 7.65, 0.6, 2.2, 10.5], [220_000, 0.35, 12, 1.5, 55, 40, 0.25, 0.6, 0.9, 3.2]),
        ("Trojan / RAT", 0.24, [140_000, 6.65, 56, 7.0, 275, 95, 7.15, 0.8, 1.3, 12.5], [90_000, 0.45, 15, 1.6, 65, 45, 0.4, 0.7, 0.8, 3.5]),
        ("Spyware / Keylogger", 0.18, [95_000, 6.15, 44, 5.8, 210, 110, 6.75, 0.3, 0.9, 9.5], [60_000, 0.45, 12, 1.3, 50, 45, 0.45, 0.5, 0.7, 2.8]),
        ("Dropper / Loader", 0.18, [48_000, 7.25, 28, 6.2, 165, 48, 7.55, 1.0, 1.8, 8.2], [35_000, 0.4, 10, 1.4, 48, 25, 0.3, 0.7, 0.8, 2.5]),
        ("Worm / Botnet", 0.18, [160_000, 6.55, 48, 6.8, 240, 82, 7.05, 0.5, 1.2, 10.0], [80_000, 0.45, 14, 1.5, 58, 35, 0.4, 0.6, 0.8, 3.0]),
    ],
}


def generate_benchmark_dataset(n_samples: int = 1800, seed: int = 42) -> Tuple[np.ndarray, List[str], List[str]]:
    """Generate a deterministic, reproducible benchmark dataset over canonical PE features."""
    rng = np.random.default_rng(seed)
    per_risk = n_samples // 3
    counts = {"benign": per_risk, "suspicious": per_risk, "malware": n_samples - 2 * per_risk}

    rows: List[np.ndarray] = []
    y_risk: List[str] = []
    y_family: List[str] = []

    bounds = [
        (512.0, 20_000_000.0),  # file_size
        (0.2, 8.0),             # entropy
        (0.0, 200.0),           # imports_count
        (1.0, 25.0),            # sections_count
        (0.0, 1200.0),          # api_calls
        (0.0, 3000.0),          # strings_count
        (0.2, 8.0),             # max_section_entropy
        (0.0, 8.0),             # rwx_sections_count
        (0.0, 10.0),            # packed_section_count
        (0.0, 60.0),            # suspicious_api_total
    ]
    integer_idx = {0, 2, 3, 4, 5, 7, 8, 9}

    for risk_cls, n_cls in counts.items():
        sub_profiles = _CLASS_PROFILES[risk_cls]
        for fam_name, frac, means, stds in sub_profiles:
            n_sub = max(1, int(round(n_cls * frac)))
            mat = rng.normal(loc=np.array(means), scale=np.array(stds), size=(n_sub, len(FEATURE_NAMES)))
            for j, (lo, hi) in enumerate(bounds):
                mat[:, j] = np.clip(mat[:, j], lo, hi)
                if j in integer_idx:
                    mat[:, j] = np.round(mat[:, j])
            # Enforce physical consistency: max_section_entropy >= overall entropy
            mat[:, 6] = np.maximum(mat[:, 6], mat[:, 1])
            rows.append(mat)
            y_risk.extend([risk_cls] * n_sub)
            y_family.extend([fam_name] * n_sub)

    X = np.vstack(rows).astype(np.float64)
    return X, y_risk, y_family


def train_and_evaluate_model(
    seed: int = 42,
    n_samples: int = 1800,
    version_tag: Optional[str] = None,
    calibration_method: str = "sigmoid",
) -> Dict[str, Any]:
    """
    Train a calibrated RandomForest risk classifier + threat-family classifier,
    evaluate on a held-out stratified test split, and save a verified artifact bundle.
    """
    settings = get_settings()
    models_dir = Path(settings.artifacts_dir) / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    X, y_risk, y_family = generate_benchmark_dataset(n_samples=n_samples, seed=seed)
    risk_classes = ["benign", "suspicious", "malware"]

    X_train, X_test, yr_train, yr_test, yf_train, yf_test = train_test_split(
        X, y_risk, y_family, test_size=0.25, random_state=seed, stratify=y_risk
    )

    # Fit companion uncalibrated tree estimator for exact SHAP TreeExplainer compatibility
    shap_rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=10,
        min_samples_leaf=3,
        random_state=seed,
        n_jobs=1,
    )
    shap_rf.fit(X_train, yr_train)

    # Calibrated risk classifier (Platt sigmoid or isotonic)
    base_rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=10,
        min_samples_leaf=3,
        random_state=seed,
        n_jobs=1,
    )
    cal_rf = CalibratedClassifierCV(estimator=base_rf, method=calibration_method, cv=3)
    cal_rf.fit(X_train, yr_train)

    # Threat-family classifier trained on non-benign samples
    non_benign_train = [i for i, r in enumerate(yr_train) if r != "benign"]
    X_fam_train = X_train[non_benign_train]
    y_fam_train_arr = [yf_train[i] for i in non_benign_train]
    fam_classes = sorted(set(y_fam_train_arr))
    fam_base = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=seed, n_jobs=1)
    fam_cal = CalibratedClassifierCV(estimator=fam_base, method="sigmoid", cv=3)
    fam_cal.fit(X_fam_train, y_fam_train_arr)

    # Evaluate on held-out test set
    test_probs = cal_rf.predict_proba(X_test)
    model_classes = list(cal_rf.classes_)
    # Reorder probability columns to canonical `risk_classes`
    col_order = [model_classes.index(c) for c in risk_classes]
    ordered_probs = test_probs[:, col_order]
    y_pred = [risk_classes[int(np.argmax(row))] for row in ordered_probs]

    # Wrap calibrated risk model with canonical class order metadata
    eval_metrics = evaluate_predictions(
        y_true=list(yr_test),
        y_pred=y_pred,
        probs=ordered_probs,
        class_names=risk_classes,
    )

    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    version = version_tag or f"rf-cal-{ts}-s{seed}"
    artifact_path = models_dir / f"{version}.joblib"

    # Reorder wrapper by storing cal_rf directly if classes match, else map inside wrapper?
    # Note: CalibratedClassifierCV sorts classes alphabetically: ['benign', 'malware', 'suspicious'].
    # Keep actual model.classes_ in bundle so probabilities always match class labels!
    bundle = {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": FEATURE_NAMES,
        "risk_model": cal_rf,
        "shap_tree_estimator": shap_rf,
        "scaler": None,
        "family_model": fam_cal,
        "risk_classes": list(cal_rf.classes_),
        "family_classes": list(fam_cal.classes_),
        "is_calibrated": True,
        "calibration_method": calibration_method,
        "metadata": {
            "version": version,
            "model_type": "CalibratedRandomForest",
            "dataset_version": SYNTHETIC_DATASET_VERSION,
            "is_synthetic_benchmark": True,
            "training_seed": seed,
            "train_samples": len(X_train),
            "test_samples": len(X_test),
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
    }
    joblib.dump(bundle, artifact_path)
    artifact_sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    return {
        "version": version,
        "model_type": "CalibratedRandomForest",
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha256,
        "risk_classes": list(cal_rf.classes_),
        "family_classes": list(fam_cal.classes_),
        "dataset_version": SYNTHETIC_DATASET_VERSION,
        "training_seed": seed,
        "calibration_method": calibration_method,
        "evaluation": eval_metrics,
        "metadata": bundle["metadata"],
    }
