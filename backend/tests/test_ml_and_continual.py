"""Tests for deterministic inference, ML training/calibration, SHAP, and continual learning."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from backend.core.config import get_settings
from backend.core.exceptions import SentinelError
from backend.ml.classifier import ModelRegistry
from backend.ml.continual import run_continual_benchmark_suite
from backend.ml.evaluation import evaluate_predictions
from backend.ml.features import extract_feature_dict
from backend.ml.heuristic import evaluate_heuristic
from backend.ml.training import train_and_evaluate_model


def test_heuristic_is_deterministic_and_labeled():
    features, _ = extract_feature_dict(
        {
            "file_size": 45056,
            "entropy": 7.5,
            "imports_count": 55,
            "sections_count": 7,
            "api_calls": 290,
            "strings_count": 50,
            "suspicious_api_total": 8,
            "packed_section_count": 2,
        }
    )
    r1 = evaluate_heuristic(features)
    r2 = evaluate_heuristic(features)
    assert r1["risk_score"] == r2["risk_score"]
    assert r1["confidence"] == r2["confidence"]
    assert r1["verdict"] == r2["verdict"]
    assert r1["analysis_mode"] == "heuristic"
    assert r1["calibrated_probabilities"] is None


def test_ml_registry_requires_artifact_when_unloaded():
    reg = ModelRegistry()
    features, _ = extract_feature_dict({"file_size": 1000, "entropy": 4.0})
    with pytest.raises(SentinelError) as exc:
        reg.predict(features)
    assert exc.value.status_code == 503


def test_ml_training_calibration_evaluation_and_shap(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()

    res = train_and_evaluate_model(seed=7, n_samples=600, version_tag="test-rf-v1")
    assert Path(res["artifact_path"]).exists()
    ev = res["evaluation"]
    assert 0.0 <= ev["accuracy"] <= 1.0
    assert 0.0 <= ev["f1_macro"] <= 1.0
    assert ev["ece"] is not None
    assert ev["brier_score"] is not None
    assert ev["roc_auc"] is not None
    assert len(ev["confusion_matrix"]) == 3

    reg = ModelRegistry()
    reg.load_artifact("test-rf-v1", Path(res["artifact_path"]), expected_sha256=res["artifact_sha256"])

    mal_feats, _ = extract_feature_dict(
        {
            "file_size": 120_000,
            "entropy": 7.45,
            "imports_count": 58,
            "sections_count": 7,
            "api_calls": 280,
            "strings_count": 65,
            "max_section_entropy": 7.75,
            "rwx_sections_count": 1,
            "packed_section_count": 2,
            "suspicious_api_total": 12,
        }
    )
    pred1 = reg.predict(mal_feats)
    pred2 = reg.predict(mal_feats)
    assert pred1["analysis_mode"] == "ml_inference"
    assert pred1["model_version"] == "test-rf-v1"
    assert pred1["risk_score"] == pred2["risk_score"]
    assert pred1["calibrated_probabilities"]["is_calibrated"] is True
    assert len(pred1["feature_contributions"]) == 10
    get_settings.cache_clear()


def test_evaluation_metrics_exactness():
    y_true = ["benign", "benign", "malware", "malware"]
    y_pred = ["benign", "malware", "malware", "malware"]
    probs = np.array([[0.9, 0.1], [0.4, 0.6], [0.1, 0.9], [0.2, 0.8]])
    m = evaluate_predictions(y_true, y_pred, probs, ["benign", "malware"])
    assert m["accuracy"] == 0.75
    assert m["fpr"] == 0.5
    assert m["fnr"] == 0.0
    assert m["confusion_matrix"] == [[1, 1], [0, 2]]


def test_continual_learning_gan_replay_pipeline(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()

    suite = run_continual_benchmark_suite(
        strategies=["noreplay", "standard_replay", "gan_unfiltered", "gan_perbatch", "gan_perclass"],
        num_classes=6,
        base_classes=3,
        samples_per_class=40,
        epochs_per_task=4,
        replay_samples_per_class=10,
        seed=123,
    )
    assert suite["num_tasks"] == 4
    assert len(suite["runs"]) == 5
    for run in suite["runs"]:
        assert 0.0 <= run["final_accuracy"] <= 100.0
        assert len(run["per_task_accuracy"]) == 4
        assert len(run["class_retention"]) == 6
        ckpt = Path(tmp_path / "artifacts" / "checkpoints" / f"{run['checkpoint_version']}.joblib")
        assert ckpt.exists()
    get_settings.cache_clear()
