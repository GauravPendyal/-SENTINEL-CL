"""Rigorous classification evaluation & probability calibration metrics."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.preprocessing import label_binarize


def expected_calibration_error(y_true_idx: np.ndarray, probs: np.ndarray, n_bins: int = 10) -> float:
    """Compute top-label Expected Calibration Error (ECE)."""
    confidences = np.max(probs, axis=1)
    predictions = np.argmax(probs, axis=1)
    accuracies = (predictions == y_true_idx).astype(np.float64)

    bin_boundaries = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true_idx)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        mask = (confidences > bin_boundaries[i]) & (confidences <= bin_boundaries[i + 1])
        if i == 0:
            mask = mask | (confidences == 0.0)
        count = int(np.sum(mask))
        if count > 0:
            bin_acc = float(np.mean(accuracies[mask]))
            bin_conf = float(np.mean(confidences[mask]))
            ece += (count / n) * abs(bin_acc - bin_conf)
    return round(float(ece), 5)


def evaluate_predictions(
    y_true: List[str],
    y_pred: List[str],
    probs: Optional[np.ndarray],
    class_names: List[str],
    positive_classes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Compute full classification, calibration, and error-rate metrics."""
    acc = float(accuracy_score(y_true, y_pred))
    p_macro, r_macro, f1_macro, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=class_names, average="macro", zero_division=0
    )
    _, _, f1_weighted, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=class_names, average="weighted", zero_division=0
    )
    p_cls, r_cls, f1_cls, sup_cls = precision_recall_fscore_support(
        y_true, y_pred, labels=class_names, average=None, zero_division=0
    )
    cm = confusion_matrix(y_true, y_pred, labels=class_names)

    per_class = {
        cls: {
            "precision": round(float(p_cls[i]), 4),
            "recall": round(float(r_cls[i]), 4),
            "f1": round(float(f1_cls[i]), 4),
            "support": int(sup_cls[i]),
        }
        for i, cls in enumerate(class_names)
    }

    roc_auc: Optional[float] = None
    pr_auc: Optional[float] = None
    brier: Optional[float] = None
    ece: Optional[float] = None

    class_to_idx = {c: i for i, c in enumerate(class_names)}
    y_idx = np.array([class_to_idx[y] for y in y_true], dtype=np.int64)

    if probs is not None and probs.shape[0] == len(y_true) and probs.shape[1] == len(class_names):
        ece = expected_calibration_error(y_idx, probs)
        if len(class_names) == 2:
            pos_probs = probs[:, 1]
            brier = round(float(brier_score_loss(y_idx, pos_probs)), 5)
            if len(set(y_idx)) > 1:
                roc_auc = round(float(roc_auc_score(y_idx, pos_probs)), 4)
                pr_auc = round(float(average_precision_score(y_idx, pos_probs)), 4)
        else:
            y_bin = label_binarize(y_idx, classes=list(range(len(class_names))))
            brier = round(float(np.mean(np.sum((probs - y_bin) ** 2, axis=1))), 5)
            try:
                roc_auc = round(float(roc_auc_score(y_bin, probs, average="macro", multi_class="ovr")), 4)
                pr_auc = round(float(average_precision_score(y_bin, probs, average="macro")), 4)
            except ValueError:
                roc_auc = None
                pr_auc = None

    # Compute binary threat detection FPR/FNR relative to benign vs non-benign
    pos_set = set(positive_classes or [c for c in class_names if c != "benign"])
    y_true_pos = np.array([1 if y in pos_set else 0 for y in y_true])
    y_pred_pos = np.array([1 if y in pos_set else 0 for y in y_pred])

    fp = int(np.sum((y_pred_pos == 1) & (y_true_pos == 0)))
    tn = int(np.sum((y_pred_pos == 0) & (y_true_pos == 0)))
    fn = int(np.sum((y_pred_pos == 0) & (y_true_pos == 1)))
    tp = int(np.sum((y_pred_pos == 1) & (y_true_pos == 1)))

    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else 0.0

    return {
        "accuracy": round(acc, 4),
        "precision_macro": round(float(p_macro), 4),
        "recall_macro": round(float(r_macro), 4),
        "f1_macro": round(float(f1_macro), 4),
        "f1_weighted": round(float(f1_weighted), 4),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "brier_score": brier,
        "ece": ece,
        "fpr": fpr,
        "fnr": fnr,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
        "sample_count": len(y_true),
    }
