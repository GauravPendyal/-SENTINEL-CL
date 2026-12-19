"""Unit and API tests for Transfer Learning + Conditional GAN Memory Replay."""

from __future__ import annotations

import io
from pathlib import Path

import numpy as np

from backend.core.config import get_settings
from backend.ml.classifier import ModelRegistry
from backend.ml.continual import run_continual_benchmark_suite
from backend.ml.features import FEATURE_NAMES, extract_feature_dict
from backend.ml.training import adapt_transfer_gan_model, train_transfer_gan_model
from backend.ml.transfer_gan import (
    ConditionalMemoryGAN,
    FeatureStandardizer,
    TransferMalwareNet,
    compute_integrated_gradients,
)
from backend.tests.conftest import build_minimal_pe


def _register_headers(client, email: str = "tgan@sentinel.local") -> dict[str, str]:
    r = client.post("/api/auth/register", json={"email": email, "password": "StrongPassword123!"})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_transfer_net_frozen_vs_finetune_backbone():
    rng = np.random.default_rng(7)
    X = rng.normal(0, 1, (64, 10)).astype(np.float32)
    y = rng.integers(0, 3, size=64, dtype=np.int64)

    net = TransferMalwareNet(input_dim=10, num_classes=3, seed=7)
    net.snapshot_source_backbone()
    orig_w1 = net.params["W1"].copy()
    orig_w4 = net.params["W4"].copy()

    # Frozen mode must NOT modify backbone weights
    for _ in range(5):
        net.train_step(X, y, transfer_mode="frozen_backbone")
    assert np.allclose(net.params["W1"], orig_w1)
    assert not np.allclose(net.params["W4"], orig_w4)

    # Fine-tune mode updates backbone gently with L2-SP anchoring
    net.train_step(X, y, transfer_mode="fine_tune", backbone_lr_mult=0.25, l2sp_lambda=0.01)
    assert not np.allclose(net.params["W1"], orig_w1)


def test_conditional_memory_gan_and_integrated_gradients():
    rng = np.random.default_rng(11)
    X_raw = np.abs(rng.normal([50000, 6.5, 40, 6, 180, 120, 7.0, 0.5, 1.0, 6.0], [10000, 0.5, 10, 1, 40, 30, 0.4, 0.2, 0.3, 2.0], size=(90, 10)))
    y = np.array([0] * 30 + [1] * 30 + [2] * 30, dtype=np.int64)

    scaler = FeatureStandardizer().fit(X_raw)
    Xs = scaler.transform(X_raw)

    net = TransferMalwareNet(10, 3, seed=11)
    for _ in range(8):
        net.train_step(Xs, y, transfer_mode="scratch")

    gan = ConditionalMemoryGAN(feature_dim=10, num_classes=3, noise_dim=16, seed=11)
    stats = gan.fit(Xs, y, epochs=6, seed=11)
    assert "d_loss" in stats and "g_loss" in stats

    syn_x, syn_y = gan.sample_filtered_replay(net, seen_classes=[0, 1, 2], per_class=8, seed=11)
    assert syn_x.shape == (24, 10)
    assert syn_y.shape == (24,)
    assert np.all(np.isfinite(syn_x))

    feat_dict = {FEATURE_NAMES[i]: float(X_raw[0, i]) for i in range(10)}
    ig = compute_integrated_gradients(net, scaler, feat_dict, target_class_index=1, steps=12)
    assert ig["method"] == "integrated_gradients"
    assert len(ig["contributions"]) == 10
    assert all(np.isfinite(c["contribution"]) for c in ig["contributions"])


def test_transfer_gan_train_adapt_and_inference(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()

    res = train_transfer_gan_model(seed=42, n_samples=600, version_tag="unit-tgan-v1", transfer_mode="fine_tune")
    assert res["model_type"] == "TransferGANClassifier"
    assert res["calibration_method"] == "temperature_scaling"
    assert res["metadata"]["gan_memory_enabled"] is True
    assert res["evaluation"]["accuracy"] >= 0.70

    # Incremental adaptation using ONLY internal GAN memory
    adapt = adapt_transfer_gan_model(
        Path(res["artifact_path"]),
        transfer_mode="fine_tune",
        new_samples=300,
        replay_per_class=40,
        epochs=10,
        seed=99,
        version_tag="unit-tgan-adapt1",
    )
    assert adapt["parent_version"] == "unit-tgan-v1"
    assert adapt["gan_replay_samples"] == 120
    assert adapt["prior_memory_retention_acc"] >= 0.60

    reg = ModelRegistry()
    reg.load_artifact(adapt["version"], Path(adapt["artifact_path"]), expected_sha256=adapt["artifact_sha256"])
    feats, _ = extract_feature_dict(
        {
            "file_size": 150000,
            "entropy": 7.4,
            "imports_count": 50,
            "sections_count": 7,
            "api_calls": 250,
            "strings_count": 60,
            "max_section_entropy": 7.6,
            "rwx_sections_count": 1,
            "packed_section_count": 2,
            "suspicious_api_total": 11,
        }
    )
    p1 = reg.predict(feats)
    p2 = reg.predict(feats)
    assert p1["risk_score"] == p2["risk_score"]
    assert p1["calibrated_probabilities"]["calibration_method"] == "temperature_scaling"
    assert "integrated_gradients" in p1["explanation"]
    get_settings.cache_clear()


def test_transfer_gan_api_and_continual_strategy(isolated_env):
    c = isolated_env
    hdrs = _register_headers(c)

    # Train TransferGAN via API
    tr = c.post(
        "/api/ml/train",
        json={
            "model_type": "transfer_gan_mlp",
            "transfer_mode": "fine_tune",
            "n_samples": 600,
            "seed": 42,
            "activate": True,
        },
        headers=hdrs,
    )
    assert tr.status_code == 200, tr.text
    d_tr = tr.json()
    assert d_tr["model_type"] == "TransferGANClassifier"
    assert d_tr["gan_memory_enabled"] is True
    assert d_tr["is_active"] is True

    # Run incremental adaptation via API
    ad = c.post(
        "/api/ml/transfer/adapt",
        json={"base_version": d_tr["version"], "new_samples": 240, "replay_per_class": 30, "epochs": 6, "seed": 77},
        headers=hdrs,
    )
    assert ad.status_code == 200, ad.text
    assert ad.json()["parent_version"] == d_tr["version"]

    # Upload PE and verify Mode B ml_inference uses the active adapted TransferGAN model
    pe_bytes = build_minimal_pe()
    up = c.post(
        "/api/scans/upload",
        files={"file": ("sample_tgan.exe", io.BytesIO(pe_bytes), "application/octet-stream")},
        data={"analysis_mode": "ml_inference"},
        headers=hdrs,
    )
    assert up.status_code == 200, up.text
    assert up.json()["analysis_mode"] == "ml_inference"
    assert up.json()["model_version"] == ad.json()["version"]

    # Verify continual learning strategy comparison includes transfer_gan_replay
    cl = c.post(
        "/api/continual/run",
        json={
            "name": "TransferGAN CL Test",
            "strategies": ["noreplay", "transfer_gan_replay"],
            "num_classes": 6,
            "base_classes": 3,
            "samples_per_class": 36,
            "epochs_per_task": 4,
            "replay_samples_per_class": 10,
            "seed": 17,
        },
        headers=hdrs,
    )
    assert cl.status_code == 200, cl.text
    strats = {r["strategy"] for r in cl.json()["runs"]}
    assert strats == {"noreplay", "transfer_gan_replay"}
