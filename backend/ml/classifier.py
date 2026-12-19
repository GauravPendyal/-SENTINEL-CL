"""Mode B — Validated ML artifact loading and calibrated inference."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

from ..core.exceptions import SentinelError
from ..core.logging import get_logger
from .explainability import compute_shap_contributions
from .features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, features_to_array
from .transfer_gan import TransferGANClassifierWrapper, compute_integrated_gradients

logger = get_logger("sentinel.ml.classifier")

UNKNOWN_FAMILY = "Unknown / Unclassified"


class LoadedModelArtifact:
    """In-memory validated ML artifact bundle."""

    def __init__(self, version: str, path: Path, bundle: Dict[str, Any]) -> None:
        self.version = version
        self.path = path
        self.risk_model = bundle["risk_model"]
        self.shap_tree_estimator = bundle.get("shap_tree_estimator")
        self.scaler = bundle.get("scaler")
        self.family_model = bundle.get("family_model")
        self.risk_classes: List[str] = list(bundle["risk_classes"])
        self.family_classes: List[str] = list(bundle.get("family_classes", []))
        self.metadata: Dict[str, Any] = dict(bundle.get("metadata", {}))
        self.is_calibrated: bool = bool(bundle.get("is_calibrated", False))
        self.calibration_method: Optional[str] = bundle.get("calibration_method")


class ModelRegistry:
    """Manages active ML model artifact without import-time side effects."""

    def __init__(self) -> None:
        self._active: Optional[LoadedModelArtifact] = None

    @property
    def active_model(self) -> Optional[LoadedModelArtifact]:
        return self._active

    def has_active_model(self) -> bool:
        return self._active is not None

    def clear(self) -> None:
        self._active = None

    def load_artifact(self, version: str, artifact_path: Path, expected_sha256: Optional[str] = None) -> LoadedModelArtifact:
        if not artifact_path.exists():
            raise SentinelError(f"Model artifact not found: {artifact_path}", status_code=404, code="artifact_missing")

        if expected_sha256:
            actual = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
            if actual != expected_sha256:
                raise SentinelError("Model artifact checksum verification failed.", status_code=500, code="artifact_corrupt")

        bundle = joblib.load(artifact_path)
        if not isinstance(bundle, dict) or bundle.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
            raise SentinelError("Model artifact schema mismatch.", status_code=500, code="schema_mismatch")
        if list(bundle.get("feature_names", [])) != FEATURE_NAMES:
            raise SentinelError("Model artifact feature vector mismatch.", status_code=500, code="feature_mismatch")

        loaded = LoadedModelArtifact(version=version, path=artifact_path, bundle=bundle)
        self._active = loaded
        logger.info("Loaded ML model artifact", extra={"extra_fields": {"version": version, "path": str(artifact_path)}})
        return loaded

    def predict(
        self,
        features: Dict[str, float],
        pe_meta: Dict[str, Any] | None = None,
        extra_notes: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Run deterministic calibrated ML inference with SHAP attribution and uncertainty handling."""
        if self._active is None:
            raise SentinelError(
                "No trained ML model artifact is currently loaded. Train or activate a model, or use heuristic mode.",
                status_code=503,
                code="model_unavailable",
            )

        model = self._active
        x_raw = features_to_array(features)
        x_scaled = model.scaler.transform(x_raw) if model.scaler is not None else x_raw

        probs_arr = model.risk_model.predict_proba(x_scaled)[0]
        prob_map = {cls: round(float(probs_arr[i]), 5) for i, cls in enumerate(model.risk_classes)}

        top_idx = int(np.argmax(probs_arr))
        predicted_class = model.risk_classes[top_idx]
        top_prob = float(probs_arr[top_idx])

        # Shannon entropy uncertainty normalized to [0, 1]
        eps = 1e-12
        entropy_unc = -float(np.sum(probs_arr * np.log(np.clip(probs_arr, eps, 1.0)))) / float(np.log(len(probs_arr)))
        sorted_probs = np.sort(probs_arr)[::-1]
        margin = float(sorted_probs[0] - sorted_probs[1]) if len(sorted_probs) > 1 else 1.0
        uncertainty_score = round(max(0.0, min(1.0, 0.5 * (1.0 - top_prob) + 0.5 * entropy_unc)), 4)

        p_mal = prob_map.get("malware", 0.0)
        p_susp = prob_map.get("suspicious", 0.0)
        risk_score = round(max(0.0, min(100.0, (p_mal * 100.0) + (p_susp * 50.0))), 2)

        # Conservative uncertainty gate: avoid overconfident clean/malware claims when margin is tiny
        if top_prob < 0.45 or margin < 0.08:
            verdict = "Unknown / Unclassified"
            predicted_class = "unknown"
            risk_level = "Medium"
        elif predicted_class == "malware":
            verdict = "Malware Detected"
            risk_level = "Critical" if risk_score >= 80.0 else "High"
        elif predicted_class == "suspicious":
            verdict = "Suspicious File"
            risk_level = "Medium"
        else:
            verdict = "File is Clean"
            risk_level = "Low" if risk_score >= 10.0 else "None"

        # Threat family assignment only if malware/suspicious AND family classifier has sufficient probability
        threat_family = "None"
        family_probs: Dict[str, float] = {}
        if predicted_class in {"malware", "suspicious", "unknown"}:
            if model.family_model is not None and model.family_classes:
                f_probs = model.family_model.predict_proba(x_scaled)[0]
                family_probs = {
                    model.family_classes[i]: round(float(f_probs[i]), 4)
                    for i in range(len(model.family_classes))
                }
                f_top_idx = int(np.argmax(f_probs))
                f_top_prob = float(f_probs[f_top_idx])
                if f_top_prob >= 0.45:
                    threat_family = model.family_classes[f_top_idx]
                else:
                    threat_family = UNKNOWN_FAMILY
            else:
                threat_family = UNKNOWN_FAMILY

        # Explainability: SHAP TreeExplainer for tree models, Integrated Gradients for TransferGAN neural net
        if isinstance(model.risk_model, TransferGANClassifierWrapper) and model.scaler is not None:
            ig_out = compute_integrated_gradients(
                model.risk_model.net,
                model.scaler,
                features,
                target_class_index=min(top_idx, len(model.risk_classes) - 1),
            )
            contributions = ig_out["contributions"]
            xai_method = ig_out["method"]
        elif model.shap_tree_estimator is not None:
            shap_out = compute_shap_contributions(
                model.shap_tree_estimator,
                x_raw,
                features,
                target_class_index=min(top_idx, len(model.risk_classes) - 1),
            )
            contributions = shap_out["contributions"]
            xai_method = shap_out["method"]
        else:
            contributions = []
            xai_method = "unavailable"

        top_feats = contributions[:3]
        xai_label = "IG" if xai_method == "integrated_gradients" else "SHAP"
        evidence = [
            f"{c['label']} = {c['value']:.2f} ({c['direction']}, {xai_label} {c['contribution']:+.4f})"
            for c in top_feats
        ]
        if pe_meta and pe_meta.get("suspicious_api_total", 0) > 0:
            evidence.append(f"Observed {pe_meta['suspicious_api_total']} suspicious Win32 API imports.")

        limitations = [
            f"Predictions produced by {model.metadata.get('model_type', 'RandomForest')} ({model.version}) trained on dataset '{model.metadata.get('dataset_version', 'unknown')}'.",
            "Static PE features only; packed or runtime-decrypted payloads may require dynamic sandboxing.",
        ]
        if model.metadata.get("is_synthetic_benchmark"):
            limitations.append(
                "Current active model was trained on the built-in reproducible synthetic PE benchmark dataset; supply a real labeled corpus for production threat deployment."
            )
        if extra_notes:
            limitations.extend(extra_notes)
        if threat_family == UNKNOWN_FAMILY:
            limitations.append("Threat family probability did not exceed the 0.45 confidence threshold; reported as Unknown / Unclassified.")

        confidence = round(top_prob * 100.0, 2)
        top_desc = top_feats[0]["label"] if top_feats else "static feature vector"
        explanation = (
            f"Calibrated ML model ({model.version}) predicted '{verdict}' with {confidence:.1f}% probability "
            f"(uncertainty {uncertainty_score:.3f}, XAI: {xai_method}). "
            f"Top contributing feature: {top_desc}. Threat family: {threat_family}."
        )

        return {
            "analysis_mode": "ml_inference",
            "model_version": model.version,
            "verdict": verdict,
            "predicted_class": predicted_class,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "confidence": confidence,
            "uncertainty_score": uncertainty_score,
            "threat_family": threat_family,
            "calibrated_probabilities": {
                "risk_classes": prob_map,
                "family_probabilities": family_probs,
                "is_calibrated": model.is_calibrated,
                "calibration_method": model.calibration_method,
            },
            "feature_contributions": contributions,
            "evidence": evidence,
            "limitations": limitations,
            "explanation": explanation,
        }


model_registry = ModelRegistry()
