"""SHAP-backed explainability for tree-based ML artifacts."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
import shap

from .features import FEATURE_LABELS, FEATURE_NAMES


def compute_shap_contributions(
    estimator: Any,
    x_array: np.ndarray,
    features: Dict[str, float],
    target_class_index: int,
) -> Dict[str, Any]:
    """
    Compute real SHAP feature attributions for a compatible tree estimator.
    Returns exact SHAP values with direction of influence and method provenance.
    """
    try:
        explainer = shap.TreeExplainer(estimator)
        shap_vals = explainer.shap_values(x_array)

        # Normalize SHAP output shapes across binary / multiclass / shap versions
        if isinstance(shap_vals, list):
            vec = np.asarray(shap_vals[target_class_index])[0]
        else:
            arr = np.asarray(shap_vals)
            if arr.ndim == 3:
                vec = arr[0, :, target_class_index]
            elif arr.ndim == 2:
                vec = arr[0, :]
            else:
                vec = arr.flatten()

        contributions: List[Dict[str, Any]] = []
        for idx, feat_name in enumerate(FEATURE_NAMES):
            val = float(vec[idx])
            contributions.append(
                {
                    "feature": feat_name,
                    "label": FEATURE_LABELS.get(feat_name, feat_name),
                    "value": float(features[feat_name]),
                    "contribution": round(val, 5),
                    "direction": "risk_increasing" if val > 0 else "risk_decreasing" if val < 0 else "neutral",
                    "reason": f"SHAP attribution ({'+' if val >= 0 else ''}{val:.4f}) on {FEATURE_LABELS.get(feat_name, feat_name)}",
                }
            )
        contributions.sort(key=lambda c: abs(c["contribution"]), reverse=True)
        return {"method": "shap_tree_explainer", "contributions": contributions}
    except Exception as exc:
        # Fallback to global feature importances signed by deviation from neutral
        importances = getattr(estimator, "feature_importances_", None)
        contributions = []
        for idx, feat_name in enumerate(FEATURE_NAMES):
            imp = float(importances[idx]) if importances is not None else 0.0
            contributions.append(
                {
                    "feature": feat_name,
                    "label": FEATURE_LABELS.get(feat_name, feat_name),
                    "value": float(features[feat_name]),
                    "contribution": round(imp, 5),
                    "direction": "model_importance",
                    "reason": f"Model feature importance ({imp:.4f}); SHAP unavailable ({type(exc).__name__})",
                }
            )
        contributions.sort(key=lambda c: abs(c["contribution"]), reverse=True)
        return {"method": "tree_feature_importance_fallback", "contributions": contributions}
