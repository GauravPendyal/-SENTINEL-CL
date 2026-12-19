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
from .transfer_gan import (
    ConditionalMemoryGAN,
    FeatureStandardizer,
    TransferGANClassifierWrapper,
    TransferMalwareNet,
    fit_temperature,
)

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


def train_transfer_gan_model(
    seed: int = 42,
    n_samples: int = 1800,
    version_tag: Optional[str] = None,
    transfer_mode: str = "fine_tune",
) -> Dict[str, Any]:
    """Train a Transfer Learning neural classifier with Conditional GAN Memory Replay.

    Stages:
      1. Pretrain source backbone (10 -> 64 -> 32) on binary benign-vs-threat representation.
      2. Transfer backbone weights to multi-class risk head & threat-family head using
         either `frozen_backbone` or differential-LR `fine_tune` with L2-SP anchoring.
      3. Train Conditional Feature-Space GAN memory keepers for risk & family replay.
      4. Fit post-hoc Temperature Scaling probability calibration on a held-out val split.
      5. Evaluate strictly on held-out test split and persist verified `.joblib` artifact.
    """
    settings = get_settings()
    models_dir = Path(settings.artifacts_dir) / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    X, y_risk, y_family = generate_benchmark_dataset(n_samples=n_samples, seed=seed)
    risk_classes = ["benign", "malware", "suspicious"]
    r_to_idx = {c: i for i, c in enumerate(risk_classes)}

    # Split: 60% train, 15% validation (temperature calibration), 25% held-out test
    X_tmp, X_test, yr_tmp, yr_test, yf_tmp, _yf_test = train_test_split(
        X, y_risk, y_family, test_size=0.25, random_state=seed, stratify=y_risk
    )
    X_train, X_val, yr_train, yr_val, yf_train, _yf_val = train_test_split(
        X_tmp, yr_tmp, yf_tmp, test_size=0.20, random_state=seed, stratify=yr_tmp
    )

    scaler = FeatureStandardizer(log_transform=True).fit(X_train)
    Xs_train = scaler.transform(X_train)
    Xs_val = scaler.transform(X_val)
    Xs_test = scaler.transform(X_test)

    yr_train_idx = np.array([r_to_idx[c] for c in yr_train], dtype=np.int64)
    yr_val_idx = np.array([r_to_idx[c] for c in yr_val], dtype=np.int64)
    y_bin_train = np.array([0 if c == "benign" else 1 for c in yr_train], dtype=np.int64)

    rng = np.random.default_rng(seed)
    feat_dim = Xs_train.shape[1]

    # Stage 1: Source Backbone Pretraining (binary benign vs threat representation)
    source_net = TransferMalwareNet(input_dim=feat_dim, num_classes=2, seed=seed, lr=5e-3)
    bs = 32
    for _ in range(18):
        perm = rng.permutation(len(Xs_train))
        for start in range(0, len(Xs_train), bs):
            idx = perm[start : start + bs]
            source_net.train_step(Xs_train[idx], y_bin_train[idx], transfer_mode="scratch", l2sp_lambda=0.0)
    backbone_snapshot = {k: source_net.params[k].copy() for k in TransferMalwareNet.BACKBONE_KEYS}

    # Stage 2a: Transfer to 3-class Risk Head
    risk_net = TransferMalwareNet(input_dim=feat_dim, num_classes=len(risk_classes), seed=seed + 1, lr=4e-3)
    risk_net.load_backbone(backbone_snapshot, reset_head=True, seed=seed + 1)
    for _ in range(26):
        perm = rng.permutation(len(Xs_train))
        for start in range(0, len(Xs_train), bs):
            idx = perm[start : start + bs]
            risk_net.train_step(
                Xs_train[idx],
                yr_train_idx[idx],
                transfer_mode=transfer_mode,
                backbone_lr_mult=0.25,
                l2sp_lambda=0.01,
            )

    # Stage 2b: Transfer the SAME pretrained backbone to Threat-Family Head (non-benign)
    nb_idx = [i for i, r in enumerate(yr_train) if r != "benign"]
    Xs_fam = Xs_train[nb_idx]
    yf_nb = [yf_train[i] for i in nb_idx]
    fam_classes = sorted(set(yf_nb))
    f_to_idx = {c: i for i, c in enumerate(fam_classes)}
    yf_nb_idx = np.array([f_to_idx[c] for c in yf_nb], dtype=np.int64)

    fam_net = TransferMalwareNet(input_dim=feat_dim, num_classes=len(fam_classes), seed=seed + 2, lr=4e-3)
    fam_net.load_backbone(backbone_snapshot, reset_head=True, seed=seed + 2)
    for _ in range(30):
        perm = rng.permutation(len(Xs_fam))
        for start in range(0, len(Xs_fam), bs):
            idx = perm[start : start + bs]
            fam_net.train_step(
                Xs_fam[idx],
                yf_nb_idx[idx],
                transfer_mode=transfer_mode,
                backbone_lr_mult=0.35,
                l2sp_lambda=0.008,
            )

    # Stage 3: Train Conditional GAN Memory Keepers (no raw samples retained for future adaptation)
    risk_gan = ConditionalMemoryGAN(feature_dim=feat_dim, num_classes=len(risk_classes), noise_dim=16, seed=seed + 10)
    risk_gan_stats = risk_gan.fit(Xs_train, yr_train_idx, epochs=22, seed=seed + 10)

    fam_gan = ConditionalMemoryGAN(feature_dim=feat_dim, num_classes=len(fam_classes), noise_dim=16, seed=seed + 11)
    fam_gan_stats = fam_gan.fit(Xs_fam, yf_nb_idx, epochs=20, seed=seed + 11)

    # Stage 4: Temperature Scaling calibration on validation split
    val_logits = risk_net.predict_logits(Xs_val)
    temp_risk = fit_temperature(val_logits, yr_val_idx)

    risk_wrapper = TransferGANClassifierWrapper(
        net=risk_net,
        classes=risk_classes,
        temperature=temp_risk,
        gan_memory=risk_gan,
        transfer_mode=transfer_mode,
    )
    fam_wrapper = TransferGANClassifierWrapper(
        net=fam_net,
        classes=fam_classes,
        temperature=1.0,
        gan_memory=fam_gan,
        transfer_mode=transfer_mode,
    )

    # Stage 5: Evaluate strictly on held-out test split
    test_probs = risk_wrapper.predict_proba(Xs_test)
    eval_order = ["benign", "suspicious", "malware"]
    col_order = [risk_classes.index(c) for c in eval_order]
    ordered_probs = test_probs[:, col_order]
    y_pred = [eval_order[int(np.argmax(row))] for row in ordered_probs]

    eval_metrics = evaluate_predictions(
        y_true=list(yr_test),
        y_pred=y_pred,
        probs=ordered_probs,
        class_names=eval_order,
    )

    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    version = version_tag or f"tgan-{transfer_mode[:4]}-{ts}-s{seed}"
    artifact_path = models_dir / f"{version}.joblib"

    metadata = {
        "version": version,
        "model_type": "TransferGANClassifier",
        "transfer_mode": transfer_mode,
        "backbone_arch": "10->64->32 (ReLU, binary-pretrained + L2-SP)",
        "gan_memory_enabled": True,
        "gan_loss": {"risk": risk_gan_stats, "family": fam_gan_stats},
        "temperature": temp_risk,
        "dataset_version": SYNTHETIC_DATASET_VERSION,
        "is_synthetic_benchmark": True,
        "training_seed": seed,
        "train_samples": len(X_train),
        "val_samples": len(X_val),
        "test_samples": len(X_test),
        "adaptation_step": 0,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    bundle = {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": FEATURE_NAMES,
        "risk_model": risk_wrapper,
        "shap_tree_estimator": None,
        "scaler": scaler,
        "family_model": fam_wrapper,
        "risk_classes": risk_classes,
        "family_classes": fam_classes,
        "is_calibrated": True,
        "calibration_method": "temperature_scaling",
        "metadata": metadata,
    }
    joblib.dump(bundle, artifact_path)
    artifact_sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    return {
        "version": version,
        "model_type": "TransferGANClassifier",
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha256,
        "risk_classes": risk_classes,
        "family_classes": fam_classes,
        "dataset_version": SYNTHETIC_DATASET_VERSION,
        "training_seed": seed,
        "calibration_method": "temperature_scaling",
        "evaluation": eval_metrics,
        "metadata": metadata,
    }


def adapt_transfer_gan_model(
    base_artifact_path: Path,
    transfer_mode: str = "fine_tune",
    new_samples: int = 600,
    replay_per_class: int = 80,
    epochs: int = 18,
    seed: int = 99,
    version_tag: Optional[str] = None,
) -> Dict[str, Any]:
    """Incrementally adapt an existing TransferGAN model using ONLY its GAN memory for past classes.

    Combines new shifted-distribution samples with synthetic past-class vectors generated by the
    model's internal `ConditionalMemoryGAN`, applies L2-SP transfer regularization + Knowledge
    Distillation against a frozen teacher snapshot, updates the GAN memory bank, recalibrates
    temperature, and evaluates retention + adaptation on a combined held-out test set.
    """
    settings = get_settings()
    models_dir = Path(settings.artifacts_dir) / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    bundle = joblib.load(base_artifact_path)
    risk_wrapper: TransferGANClassifierWrapper = bundle["risk_model"]
    scaler: FeatureStandardizer = bundle["scaler"]
    if not isinstance(risk_wrapper, TransferGANClassifierWrapper) or risk_wrapper.gan_memory is None:
        raise ValueError("Base artifact is not a TransferGANClassifier with GAN memory enabled.")

    base_meta = dict(bundle.get("metadata", {}))
    risk_classes: List[str] = list(bundle["risk_classes"])
    r_to_idx = {c: i for i, c in enumerate(risk_classes)}

    # Generate new target-domain batch (simulated drift/new campaign seed)
    X_new_all, yr_new_all, _yf_new_all = generate_benchmark_dataset(n_samples=new_samples, seed=seed)
    X_new_tr_val, X_new_test, yr_new_tr_val, yr_new_test = train_test_split(
        X_new_all, yr_new_all, test_size=0.25, random_state=seed, stratify=yr_new_all
    )
    X_new_tr, X_new_val, yr_new_tr, yr_new_val = train_test_split(
        X_new_tr_val, yr_new_tr_val, test_size=0.20, random_state=seed, stratify=yr_new_tr_val
    )

    # Prior benchmark test set to explicitly quantify memory retention
    X_old_all, yr_old_all, _ = generate_benchmark_dataset(n_samples=600, seed=int(base_meta.get("training_seed", 42)))
    _, X_old_test, _, yr_old_test = train_test_split(
        X_old_all, yr_old_all, test_size=0.40, random_state=int(base_meta.get("training_seed", 42)), stratify=yr_old_all
    )

    Xs_new_tr = scaler.transform(X_new_tr)
    Xs_new_val = scaler.transform(X_new_val)
    Xs_new_test = scaler.transform(X_new_test)
    Xs_old_test = scaler.transform(X_old_test)
    yr_new_tr_idx = np.array([r_to_idx[c] for c in yr_new_tr], dtype=np.int64)
    yr_new_val_idx = np.array([r_to_idx[c] for c in yr_new_val], dtype=np.int64)

    # Clone net so we do not mutate loaded in-memory active artifact in place
    state = risk_wrapper.clone_state()
    net: TransferMalwareNet = state["net"]
    old_gan: ConditionalMemoryGAN = state["gan_memory"]
    teacher_params = net.copy_params()
    net.snapshot_source_backbone()

    # Synthesize past memory strictly from old GAN (NO raw historical samples used!)
    seen_ids = list(range(len(risk_classes)))
    syn_x, syn_y = old_gan.sample_filtered_replay(
        teacher=net,
        seen_classes=seen_ids,
        per_class=replay_per_class,
        seed=seed,
        oversample_factor=2,
    )

    comb_x = np.vstack([Xs_new_tr, syn_x])
    comb_y = np.concatenate([yr_new_tr_idx, syn_y])
    kd_mask = np.zeros(len(comb_x), dtype=bool)
    kd_mask[len(Xs_new_tr) :] = True

    rng = np.random.default_rng(seed)
    bs = 32
    for _ in range(epochs):
        perm = rng.permutation(len(comb_x))
        for start in range(0, len(comb_x), bs):
            idx = perm[start : start + bs]
            net.train_step(
                comb_x[idx],
                comb_y[idx],
                transfer_mode=transfer_mode,
                backbone_lr_mult=0.2,
                l2sp_lambda=0.015,
                teacher_params=teacher_params,
                kd_mask=kd_mask[idx],
                kd_alpha=0.45,
                kd_temp=2.0,
            )

    # Update GAN memory bank on new data + old GAN replay (keeps zero raw historical storage)
    new_gan = ConditionalMemoryGAN(feature_dim=Xs_new_tr.shape[1], num_classes=len(risk_classes), noise_dim=16, seed=seed + 5)
    gan_stats = new_gan.fit(comb_x, comb_y, epochs=18, seed=seed + 5)

    # Recalibrate temperature on new validation set
    new_temp = fit_temperature(net.predict_logits(Xs_new_val), yr_new_val_idx)
    adapted_wrapper = TransferGANClassifierWrapper(
        net=net,
        classes=risk_classes,
        temperature=new_temp,
        gan_memory=new_gan,
        transfer_mode=transfer_mode,
    )

    # Evaluate retention on old test set + accuracy on new test set
    eval_order = ["benign", "suspicious", "malware"]
    col_order = [risk_classes.index(c) for c in eval_order]

    old_probs = adapted_wrapper.predict_proba(Xs_old_test)[:, col_order]
    old_preds = [eval_order[int(np.argmax(r))] for r in old_probs]
    old_acc = round(float(np.mean([p == t for p, t in zip(old_preds, yr_old_test)])), 4)

    new_probs = adapted_wrapper.predict_proba(Xs_new_test)[:, col_order]
    new_preds = [eval_order[int(np.argmax(r))] for r in new_probs]
    eval_metrics = evaluate_predictions(
        y_true=list(yr_new_test),
        y_pred=new_preds,
        probs=new_probs,
        class_names=eval_order,
    )

    step_num = int(base_meta.get("adaptation_step", 0)) + 1
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    version = version_tag or f"tgan-adapt{step_num}-{ts}-s{seed}"
    artifact_path = models_dir / f"{version}.joblib"

    metadata = {
        **base_meta,
        "version": version,
        "parent_version": base_meta.get("version"),
        "transfer_mode": transfer_mode,
        "adaptation_step": step_num,
        "gan_memory_enabled": True,
        "gan_replay_used": int(len(syn_x)),
        "prior_memory_retention_acc": old_acc,
        "gan_loss": gan_stats,
        "temperature": new_temp,
        "training_seed": seed,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    new_bundle = {
        **bundle,
        "risk_model": adapted_wrapper,
        "metadata": metadata,
    }
    joblib.dump(new_bundle, artifact_path)
    artifact_sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    return {
        "version": version,
        "parent_version": base_meta.get("version"),
        "model_type": "TransferGANClassifier",
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha256,
        "risk_classes": risk_classes,
        "family_classes": list(bundle.get("family_classes", [])),
        "dataset_version": f"{SYNTHETIC_DATASET_VERSION}_adapt{step_num}",
        "training_seed": seed,
        "calibration_method": "temperature_scaling",
        "prior_memory_retention_acc": old_acc,
        "gan_replay_samples": int(len(syn_x)),
        "evaluation": eval_metrics,
        "metadata": metadata,
    }
