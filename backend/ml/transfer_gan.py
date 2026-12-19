"""Transfer Learning + Conditional GAN Generative Replay for SENTINEL-CL.

Implements a pure-NumPy neural transfer-learning architecture (no PyTorch DLL dependency):
1. Pretrained source backbone (input_dim -> 64 -> 32, ReLU) capturing transferable PE patterns.
2. Target classification head (32 -> 16 -> num_classes) supporting `frozen_backbone` or
   differential-LR `fine_tune` with L2-SP anchoring to prevent backbone drift.
3. Conditional Feature-Space GAN memory keeper (Generator + Discriminator with label smoothing
   and feature matching) that replays synthetic past-class vectors without storing raw binaries.
4. Knowledge Distillation (soft-target KL loss) + per-class L1 logit-prototype filtering on
   replayed GAN samples to preserve prior memory across incremental updates.
5. Post-hoc Temperature Scaling calibration & exact Integrated-Gradients XAI attributions.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from scipy.optimize import minimize_scalar

from .features import FEATURE_LABELS, FEATURE_NAMES


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exps = np.exp(np.clip(shifted, -50.0, 50.0))
    return exps / np.sum(exps, axis=1, keepdims=True)


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -40.0, 40.0)))


def _leaky_relu(x: np.ndarray, alpha: float = 0.2) -> np.ndarray:
    return np.where(x > 0.0, x, alpha * x)


def _leaky_relu_grad(pre: np.ndarray, alpha: float = 0.2) -> np.ndarray:
    return np.where(pre > 0.0, 1.0, alpha)


class FeatureStandardizer:
    """Log-stabilized feature scaler for heterogeneous PE static metrics."""

    LOG_INDICES = (0, 2, 3, 4, 5, 7, 8, 9)

    def __init__(self, log_transform: bool = True) -> None:
        self.log_transform = log_transform
        self.mean: Optional[np.ndarray] = None
        self.std: Optional[np.ndarray] = None

    def _apply_log(self, X: np.ndarray) -> np.ndarray:
        out = np.asarray(X, dtype=np.float32).copy()
        if self.log_transform and out.shape[1] >= 10:
            for idx in self.LOG_INDICES:
                out[:, idx] = np.log1p(np.maximum(0.0, out[:, idx]))
        return out

    def fit(self, X: np.ndarray) -> "FeatureStandardizer":
        proc = self._apply_log(X)
        self.mean = proc.mean(axis=0, keepdims=True).astype(np.float32)
        self.std = (proc.std(axis=0, keepdims=True) + 1e-6).astype(np.float32)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        if self.mean is None or self.std is None:
            raise ValueError("FeatureStandardizer must be fitted before transform().")
        proc = self._apply_log(X)
        return ((proc - self.mean) / self.std).astype(np.float32)

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)


class _Adam:
    """Per-parameter Adam optimizer with optional per-key learning rate multipliers."""

    def __init__(
        self,
        params: Dict[str, np.ndarray],
        lr: float = 4e-3,
        beta1: float = 0.9,
        beta2: float = 0.999,
    ) -> None:
        self.lr = lr
        self.beta1 = beta1
        self.beta2 = beta2
        self.t = 0
        self.m = {k: np.zeros_like(v) for k, v in params.items()}
        self.v = {k: np.zeros_like(v) for k, v in params.items()}

    def reset_for(self, params: Dict[str, np.ndarray]) -> None:
        self.t = 0
        self.m = {k: np.zeros_like(v) for k, v in params.items()}
        self.v = {k: np.zeros_like(v) for k, v in params.items()}

    def step(
        self,
        params: Dict[str, np.ndarray],
        grads: Dict[str, np.ndarray],
        lr_mult: Optional[Dict[str, float]] = None,
    ) -> None:
        self.t += 1
        b1c = 1.0 - self.beta1 ** self.t
        b2c = 1.0 - self.beta2 ** self.t
        for k, p in params.items():
            if k not in grads:
                continue
            mult = lr_mult.get(k, 1.0) if lr_mult else 1.0
            if mult <= 0.0:
                continue
            g = grads[k]
            self.m[k] = self.beta1 * self.m[k] + (1.0 - self.beta1) * g
            self.v[k] = self.beta2 * self.v[k] + (1.0 - self.beta2) * (g * g)
            m_hat = self.m[k] / b1c
            v_hat = self.v[k] / b2c
            p -= (self.lr * mult) * m_hat / (np.sqrt(v_hat) + 1e-8)


class TransferMalwareNet:
    """Two-stage Transfer Learning neural network: Pretrained Backbone + Adaptable Head.

    Backbone: input_dim -> 64 (ReLU) -> 32 (ReLU)
    Head:     32 -> 16 (ReLU) -> num_classes
    """

    BACKBONE_KEYS = ("W1", "b1", "W2", "b2")
    HEAD_KEYS = ("W3", "b3", "W4", "b4")

    def __init__(self, input_dim: int, num_classes: int, seed: int = 42, lr: float = 4e-3) -> None:
        self.input_dim = input_dim
        self.num_classes = num_classes
        self.lr = lr
        rng = np.random.default_rng(seed)

        self.params: Dict[str, np.ndarray] = {
            # Backbone
            "W1": rng.normal(0, np.sqrt(2.0 / input_dim), (input_dim, 64)).astype(np.float32),
            "b1": np.zeros(64, dtype=np.float32),
            "W2": rng.normal(0, np.sqrt(2.0 / 64), (64, 32)).astype(np.float32),
            "b2": np.zeros(32, dtype=np.float32),
            # Target head
            "W3": rng.normal(0, np.sqrt(2.0 / 32), (32, 16)).astype(np.float32),
            "b3": np.zeros(16, dtype=np.float32),
            "W4": rng.normal(0, np.sqrt(2.0 / 16), (16, num_classes)).astype(np.float32),
            "b4": np.zeros(num_classes, dtype=np.float32),
        }
        self.source_backbone: Optional[Dict[str, np.ndarray]] = None
        self.opt = _Adam(self.params, lr=lr)

    def copy_params(self) -> Dict[str, np.ndarray]:
        return {k: v.copy() for k, v in self.params.items()}

    def snapshot_source_backbone(self) -> None:
        """Anchor current backbone weights for L2-SP transfer regularization."""
        self.source_backbone = {k: self.params[k].copy() for k in self.BACKBONE_KEYS}

    def load_backbone(self, backbone_params: Dict[str, np.ndarray], reset_head: bool = True, seed: int = 42) -> None:
        """Transfer pretrained backbone weights into this network."""
        for k in self.BACKBONE_KEYS:
            self.params[k] = backbone_params[k].copy()
        self.snapshot_source_backbone()
        if reset_head:
            rng = np.random.default_rng(seed)
            self.params["W3"] = rng.normal(0, np.sqrt(2.0 / 32), (32, 16)).astype(np.float32)
            self.params["b3"] = np.zeros(16, dtype=np.float32)
            self.params["W4"] = rng.normal(0, np.sqrt(2.0 / 16), (16, self.num_classes)).astype(np.float32)
            self.params["b4"] = np.zeros(self.num_classes, dtype=np.float32)
        self.opt.reset_for(self.params)

    def expand_output_classes(self, new_num_classes: int, seed: int = 42) -> None:
        """Grow the classification head while preserving existing class output weights."""
        if new_num_classes <= self.num_classes:
            return
        rng = np.random.default_rng(seed)
        old_c = self.num_classes
        new_W4 = rng.normal(0, np.sqrt(2.0 / 16), (16, new_num_classes)).astype(np.float32)
        new_b4 = np.zeros(new_num_classes, dtype=np.float32)
        new_W4[:, :old_c] = self.params["W4"]
        new_b4[:old_c] = self.params["b4"]
        self.params["W4"] = new_W4
        self.params["b4"] = new_b4
        self.num_classes = new_num_classes
        self.opt.reset_for(self.params)

    def forward_with_cache(
        self,
        x: np.ndarray,
        params: Optional[Dict[str, np.ndarray]] = None,
    ) -> Tuple[np.ndarray, Tuple[np.ndarray, ...]]:
        p = params or self.params
        z1 = x @ p["W1"] + p["b1"]
        a1 = np.maximum(0.0, z1)
        z2 = a1 @ p["W2"] + p["b2"]
        a2 = np.maximum(0.0, z2)
        z3 = a2 @ p["W3"] + p["b3"]
        a3 = np.maximum(0.0, z3)
        logits = a3 @ p["W4"] + p["b4"]
        return logits, (x, z1, a1, z2, a2, z3, a3)

    def extract_embeddings(self, x: np.ndarray) -> np.ndarray:
        """Return 32-dim backbone latent embedding for transfer/visualization."""
        z1 = x @ self.params["W1"] + self.params["b1"]
        a1 = np.maximum(0.0, z1)
        z2 = a1 @ self.params["W2"] + self.params["b2"]
        return np.maximum(0.0, z2)

    def predict_logits(self, x: np.ndarray, params: Optional[Dict[str, np.ndarray]] = None) -> np.ndarray:
        logits, _ = self.forward_with_cache(x, params=params)
        return logits

    def _backward_from_dlogits(
        self,
        dlogits: np.ndarray,
        cache: Tuple[np.ndarray, ...],
    ) -> Dict[str, np.ndarray]:
        x0, z1, a1, z2, a2, z3, a3 = cache
        dW4 = a3.T @ dlogits
        db4 = np.sum(dlogits, axis=0)
        da3 = dlogits @ self.params["W4"].T
        dz3 = da3 * (z3 > 0.0)
        dW3 = a2.T @ dz3
        db3 = np.sum(dz3, axis=0)
        da2 = dz3 @ self.params["W3"].T
        dz2 = da2 * (z2 > 0.0)
        dW2 = a1.T @ dz2
        db2 = np.sum(dz2, axis=0)
        da1 = dz2 @ self.params["W2"].T
        dz1 = da1 * (z1 > 0.0)
        dW1 = x0.T @ dz1
        db1 = np.sum(dz1, axis=0)
        return {"W1": dW1, "b1": db1, "W2": dW2, "b2": db2, "W3": dW3, "b3": db3, "W4": dW4, "b4": db4}

    def train_step(
        self,
        x: np.ndarray,
        y: np.ndarray,
        transfer_mode: str = "fine_tune",
        backbone_lr_mult: float = 0.25,
        l2sp_lambda: float = 0.01,
        teacher_params: Optional[Dict[str, np.ndarray]] = None,
        kd_mask: Optional[np.ndarray] = None,
        kd_alpha: float = 0.5,
        kd_temp: float = 2.0,
    ) -> float:
        bs = len(x)
        logits, cache = self.forward_with_cache(x)
        probs = _softmax(logits)
        ce_loss = -float(np.mean(np.log(np.clip(probs[np.arange(bs), y], 1e-12, 1.0))))

        dlogits = probs.copy()
        dlogits[np.arange(bs), y] -= 1.0
        dlogits /= bs

        # Optional Knowledge Distillation loss on GAN-replayed samples to preserve prior memory
        if teacher_params is not None and kd_mask is not None and np.any(kd_mask):
            old_c = teacher_params["W4"].shape[1]
            t_logits = self.predict_logits(x[kd_mask], params=teacher_params)
            s_logits_old = logits[kd_mask, :old_c]
            t_soft = _softmax(t_logits / kd_temp)
            s_soft = _softmax(s_logits_old / kd_temp)
            n_kd = int(np.sum(kd_mask))
            d_kd_old = (s_soft - t_soft) * (kd_alpha * kd_temp / n_kd)
            dlogits[kd_mask, :old_c] = (1.0 - kd_alpha) * dlogits[kd_mask, :old_c] + d_kd_old

        grads = self._backward_from_dlogits(dlogits, cache)

        # L2-SP regularization anchoring fine-tuned backbone near pretrained source weights
        if transfer_mode == "fine_tune" and self.source_backbone is not None and l2sp_lambda > 0.0:
            for k in self.BACKBONE_KEYS:
                grads[k] = grads[k] + l2sp_lambda * (self.params[k] - self.source_backbone[k])

        if transfer_mode == "frozen_backbone":
            lr_mult = {k: (0.0 if k in self.BACKBONE_KEYS else 1.0) for k in self.params}
        else:
            lr_mult = {k: (backbone_lr_mult if k in self.BACKBONE_KEYS else 1.0) for k in self.params}

        self.opt.step(self.params, grads, lr_mult=lr_mult)
        return ce_loss

    def input_gradient(self, x_single: np.ndarray, class_idx: int) -> np.ndarray:
        """Analytical gradient d(logit[class_idx]) / d(x) for a single input sample (1, D)."""
        _, (x0, z1, a1, z2, a2, z3, a3) = self.forward_with_cache(x_single)
        dlogits = np.zeros((1, self.num_classes), dtype=np.float32)
        dlogits[0, class_idx] = 1.0
        da3 = dlogits @ self.params["W4"].T
        dz3 = da3 * (z3 > 0.0)
        da2 = dz3 @ self.params["W3"].T
        dz2 = da2 * (z2 > 0.0)
        da1 = dz2 @ self.params["W2"].T
        dz1 = da1 * (z1 > 0.0)
        dx = dz1 @ self.params["W1"].T
        return dx[0]


class ConditionalMemoryGAN:
    """Conditional Feature-Space GAN with label smoothing & feature-matching stability."""

    def __init__(self, feature_dim: int, num_classes: int, noise_dim: int = 16, seed: int = 42) -> None:
        self.feature_dim = feature_dim
        self.num_classes = num_classes
        self.noise_dim = noise_dim
        rng = np.random.default_rng(seed)

        g_in = noise_dim + num_classes
        d_in = feature_dim + num_classes
        self.g_params: Dict[str, np.ndarray] = {
            "W1": rng.normal(0, np.sqrt(2.0 / g_in), (g_in, 64)).astype(np.float32),
            "b1": np.zeros(64, dtype=np.float32),
            "W2": rng.normal(0, np.sqrt(2.0 / 64), (64, feature_dim)).astype(np.float32),
            "b2": np.zeros(feature_dim, dtype=np.float32),
        }
        self.d_params: Dict[str, np.ndarray] = {
            "W1": rng.normal(0, np.sqrt(2.0 / d_in), (d_in, 64)).astype(np.float32),
            "b1": np.zeros(64, dtype=np.float32),
            "W2": rng.normal(0, np.sqrt(2.0 / 64), (64, 1)).astype(np.float32),
            "b2": np.zeros(1, dtype=np.float32),
        }
        self.opt_g = _Adam(self.g_params, lr=2e-3, beta1=0.5)
        self.opt_d = _Adam(self.d_params, lr=2e-3, beta1=0.5)

    def _one_hot(self, labels: np.ndarray) -> np.ndarray:
        oh = np.zeros((len(labels), self.num_classes), dtype=np.float32)
        oh[np.arange(len(labels)), labels] = 1.0
        return oh

    def generate(self, z: np.ndarray, labels: np.ndarray) -> np.ndarray:
        inp = np.hstack([z, self._one_hot(labels)])
        h = _leaky_relu(inp @ self.g_params["W1"] + self.g_params["b1"])
        return (h @ self.g_params["W2"] + self.g_params["b2"]).astype(np.float32)

    def fit(self, X: np.ndarray, y: np.ndarray, epochs: int = 20, seed: int = 42) -> Dict[str, float]:
        rng = np.random.default_rng(seed)
        bs = min(64, len(X))
        last_d_loss = 0.0
        last_g_loss = 0.0
        fm_weight = 0.25

        for _ in range(epochs):
            perm = rng.permutation(len(X))
            for start in range(0, len(X), bs):
                idx = perm[start : start + bs]
                xb, yb = X[idx].astype(np.float32), y[idx].astype(np.int64)
                oh = self._one_hot(yb)
                n = len(xb)

                # --- Discriminator step (label smoothing: real=0.9, fake=0.0) ---
                z = rng.normal(0, 1, (n, self.noise_dim)).astype(np.float32)
                g_in = np.hstack([z, oh])
                gh_pre = g_in @ self.g_params["W1"] + self.g_params["b1"]
                gh = _leaky_relu(gh_pre)
                fake_x = gh @ self.g_params["W2"] + self.g_params["b2"]

                dr_in = np.hstack([xb, oh])
                dr_pre = dr_in @ self.d_params["W1"] + self.d_params["b1"]
                dr_h = _leaky_relu(dr_pre)
                dr_p = _sigmoid(dr_h @ self.d_params["W2"] + self.d_params["b2"])

                df_in = np.hstack([fake_x, oh])
                df_pre = df_in @ self.d_params["W1"] + self.d_params["b1"]
                df_h = _leaky_relu(df_pre)
                df_p = _sigmoid(df_h @ self.d_params["W2"] + self.d_params["b2"])

                last_d_loss = float(
                    -0.5 * np.mean(0.9 * np.log(np.clip(dr_p, 1e-7, 1.0)) + 0.1 * np.log(np.clip(1.0 - dr_p, 1e-7, 1.0)))
                    - 0.5 * np.mean(np.log(np.clip(1.0 - df_p, 1e-7, 1.0)))
                )

                ddr_log = 0.5 * (dr_p - 0.9) / n
                ddf_log = 0.5 * df_p / n

                dW2 = dr_h.T @ ddr_log + df_h.T @ ddf_log
                db2 = np.sum(ddr_log + ddf_log, axis=0)
                ddr_h = (ddr_log @ self.d_params["W2"].T) * _leaky_relu_grad(dr_pre)
                ddf_h = (ddf_log @ self.d_params["W2"].T) * _leaky_relu_grad(df_pre)
                dW1 = dr_in.T @ ddr_h + df_in.T @ ddf_h
                db1 = np.sum(ddr_h + ddf_h, axis=0)
                self.opt_d.step(self.d_params, {"W1": dW1, "b1": db1, "W2": dW2, "b2": db2})

                # --- Generator step (adversarial + feature matching against real D hidden mean) ---
                z2 = rng.normal(0, 1, (n, self.noise_dim)).astype(np.float32)
                g2_in = np.hstack([z2, oh])
                g2_pre = g2_in @ self.g_params["W1"] + self.g_params["b1"]
                g2_h = _leaky_relu(g2_pre)
                gen_x = g2_h @ self.g_params["W2"] + self.g_params["b2"]

                df2_in = np.hstack([gen_x, oh])
                df2_pre = df2_in @ self.d_params["W1"] + self.d_params["b1"]
                df2_h = _leaky_relu(df2_pre)
                df2_p = _sigmoid(df2_h @ self.d_params["W2"] + self.d_params["b2"])

                # Real hidden activation detached target for feature matching
                dr_ref_h = _leaky_relu(dr_in @ self.d_params["W1"] + self.d_params["b1"])
                fm_diff = np.mean(df2_h, axis=0, keepdims=True) - np.mean(dr_ref_h, axis=0, keepdims=True)

                last_g_loss = float(
                    -np.mean(np.log(np.clip(df2_p, 1e-7, 1.0))) + fm_weight * np.mean(fm_diff * fm_diff)
                )

                d_adv = (df2_p - 1.0) / n
                d_df2_h = ((d_adv @ self.d_params["W2"].T) + (2.0 * fm_weight / n) * fm_diff) * _leaky_relu_grad(df2_pre)
                d_gen_x = (d_df2_h @ self.d_params["W1"].T)[:, : self.feature_dim]

                g_dW2 = g2_h.T @ d_gen_x
                g_db2 = np.sum(d_gen_x, axis=0)
                d_g2_h = (d_gen_x @ self.g_params["W2"].T) * _leaky_relu_grad(g2_pre)
                g_dW1 = g2_in.T @ d_g2_h
                g_db1 = np.sum(d_g2_h, axis=0)
                self.opt_g.step(self.g_params, {"W1": g_dW1, "b1": g_db1, "W2": g_dW2, "b2": g_db2})

        return {"d_loss": round(last_d_loss, 4), "g_loss": round(last_g_loss, 4)}

    def sample_filtered_replay(
        self,
        teacher: TransferMalwareNet,
        seen_classes: List[int],
        per_class: int,
        seed: int = 42,
        oversample_factor: int = 2,
    ) -> Tuple[np.ndarray, np.ndarray]:
        """Generate replay vectors filtered by L1 distance to per-class teacher logit prototypes."""
        if not seen_classes or per_class <= 0:
            return np.empty((0, self.feature_dim), dtype=np.float32), np.empty((0,), dtype=np.int64)
        rng = np.random.default_rng(seed)
        total = max(per_class, per_class * oversample_factor)
        xs, ys = [], []
        for cls_id in seen_classes:
            z = rng.normal(0, 1, (total, self.noise_dim)).astype(np.float32)
            lbl = np.full(total, cls_id, dtype=np.int64)
            syn_x = self.generate(z, lbl)
            logits = teacher.predict_logits(syn_x)
            proto = np.mean(logits, axis=0, keepdims=True)
            dists = np.sum(np.abs(logits - proto), axis=1)
            keep = np.argsort(dists)[:per_class]
            xs.append(syn_x[keep])
            ys.append(lbl[keep])
        return np.vstack(xs).astype(np.float32), np.concatenate(ys)


def fit_temperature(logits: np.ndarray, y_true_idx: np.ndarray) -> float:
    """Fit post-hoc temperature scaling scalar minimizing validation NLL."""

    def _nll(temp: float) -> float:
        probs = _softmax(logits / temp)
        return -float(np.mean(np.log(np.clip(probs[np.arange(len(y_true_idx)), y_true_idx], 1e-12, 1.0))))

    res = minimize_scalar(_nll, bounds=(0.25, 5.0), method="bounded")
    return round(float(res.x), 4)


def compute_integrated_gradients(
    net: TransferMalwareNet,
    standardizer: FeatureStandardizer,
    raw_features_dict: Dict[str, float],
    target_class_index: int,
    steps: int = 24,
) -> Dict[str, Any]:
    """Compute signed Integrated Gradients feature attributions in standardized input space."""
    x_raw = np.array([[float(raw_features_dict[k]) for k in FEATURE_NAMES]], dtype=np.float32)
    x_scaled = standardizer.transform(x_raw)
    baseline = np.zeros_like(x_scaled)
    delta = x_scaled - baseline

    total_grad = np.zeros_like(x_scaled[0])
    for s in range(1, steps + 1):
        alpha = s / float(steps)
        interp = baseline + alpha * delta
        total_grad += net.input_gradient(interp, target_class_index)

    ig = delta[0] * (total_grad / float(steps))
    contributions: List[Dict[str, Any]] = []
    for idx, feat_name in enumerate(FEATURE_NAMES):
        val = float(ig[idx])
        contributions.append(
            {
                "feature": feat_name,
                "label": FEATURE_LABELS.get(feat_name, feat_name),
                "value": float(raw_features_dict[feat_name]),
                "contribution": round(val, 5),
                "direction": "risk_increasing" if val > 0 else "risk_decreasing" if val < 0 else "neutral",
                "reason": f"Integrated Gradients ({val:+.4f}) on {FEATURE_LABELS.get(feat_name, feat_name)}",
            }
        )
    contributions.sort(key=lambda c: abs(c["contribution"]), reverse=True)
    return {"method": "integrated_gradients", "contributions": contributions}


class TransferGANClassifierWrapper:
    """Sklearn-compatible calibrated inference wrapper carrying its GAN Memory Keeper."""

    def __init__(
        self,
        net: TransferMalwareNet,
        classes: List[str],
        temperature: float = 1.0,
        gan_memory: Optional[ConditionalMemoryGAN] = None,
        transfer_mode: str = "fine_tune",
    ) -> None:
        self.net = net
        self.classes_ = np.array(classes)
        self.temperature = float(temperature)
        self.gan_memory = gan_memory
        self.transfer_mode = transfer_mode

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        x_arr = np.asarray(X, dtype=np.float32)
        logits = self.net.predict_logits(x_arr)
        return _softmax(logits / max(0.1, self.temperature))

    def clone_state(self) -> Dict[str, Any]:
        return copy.deepcopy(
            {
                "net": self.net,
                "classes": list(self.classes_),
                "temperature": self.temperature,
                "gan_memory": self.gan_memory,
                "transfer_mode": self.transfer_mode,
            }
        )
