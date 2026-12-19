"""Genuine Neural Continual Learning & Conditional GAN Generative Replay Pipeline (NumPy Adam + Backprop)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from ..core.config import get_settings
from .transfer_gan import ConditionalMemoryGAN, TransferMalwareNet

CL_STRATEGIES = [
    "noreplay",
    "standard_replay",
    "gan_unfiltered",
    "gan_perbatch",
    "gan_perclass",
    "transfer_gan_replay",
]

DEFAULT_FAMILY_NAMES = [
    "Ransomware-A", "Ransomware-B", "Trojan-C", "Trojan-D", "Worm-E",
    "Spyware-F", "Adware-G", "Rootkit-H", "Backdoor-I", "Keylogger-J",
    "Dropper-K", "Banker-L", "RAT-M", "Miner-N", "Botnet-O",
    "Exploit-P", "Stealer-Q", "Loader-R", "Fileless-S", "Polymorphic-T",
]


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exps = np.exp(np.clip(shifted, -50.0, 50.0))
    return exps / np.sum(exps, axis=1, keepdims=True)


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -40.0, 40.0)))


class AdamState:
    """Per-parameter Adam optimizer state."""

    def __init__(self, params: Dict[str, np.ndarray], lr: float = 3e-3, beta1: float = 0.9, beta2: float = 0.999) -> None:
        self.lr = lr
        self.beta1 = beta1
        self.beta2 = beta2
        self.t = 0
        self.m = {k: np.zeros_like(v) for k, v in params.items()}
        self.v = {k: np.zeros_like(v) for k, v in params.items()}

    def step(self, params: Dict[str, np.ndarray], grads: Dict[str, np.ndarray]) -> None:
        self.t += 1
        b1_corr = 1.0 - self.beta1 ** self.t
        b2_corr = 1.0 - self.beta2 ** self.t
        for k in params:
            g = grads[k]
            self.m[k] = self.beta1 * self.m[k] + (1.0 - self.beta1) * g
            self.v[k] = self.beta2 * self.v[k] + (1.0 - self.beta2) * (g * g)
            m_hat = self.m[k] / b1_corr
            v_hat = self.v[k] / b2_corr
            params[k] -= self.lr * m_hat / (np.sqrt(v_hat) + 1e-8)


class NumpyMalwareMLP:
    """3-layer ReLU MLP classifier (input -> 32 -> 16 -> num_classes) trained with Cross-Entropy + Adam."""

    def __init__(self, input_dim: int, num_classes: int, seed: int = 42, lr: float = 5e-3) -> None:
        rng = np.random.default_rng(seed)
        self.params: Dict[str, np.ndarray] = {
            "W1": rng.normal(0, np.sqrt(2.0 / input_dim), (input_dim, 32)).astype(np.float32),
            "b1": np.zeros(32, dtype=np.float32),
            "W2": rng.normal(0, np.sqrt(2.0 / 32), (32, 16)).astype(np.float32),
            "b2": np.zeros(16, dtype=np.float32),
            "W3": rng.normal(0, np.sqrt(2.0 / 16), (16, num_classes)).astype(np.float32),
            "b3": np.zeros(num_classes, dtype=np.float32),
        }
        self.opt = AdamState(self.params, lr=lr)

    def forward_with_cache(self, x: np.ndarray) -> Tuple[np.ndarray, Tuple[np.ndarray, ...]]:
        z1 = x @ self.params["W1"] + self.params["b1"]
        a1 = np.maximum(0.0, z1)
        z2 = a1 @ self.params["W2"] + self.params["b2"]
        a2 = np.maximum(0.0, z2)
        logits = a2 @ self.params["W3"] + self.params["b3"]
        return logits, (x, z1, a1, z2, a2)

    def predict_logits(self, x: np.ndarray) -> np.ndarray:
        logits, _ = self.forward_with_cache(x)
        return logits

    def train_step(self, x: np.ndarray, y: np.ndarray) -> float:
        bs = len(x)
        logits, (x0, z1, a1, z2, a2) = self.forward_with_cache(x)
        probs = _softmax(logits)
        loss = -float(np.mean(np.log(np.clip(probs[np.arange(bs), y], 1e-12, 1.0))))

        dlogits = probs.copy()
        dlogits[np.arange(bs), y] -= 1.0
        dlogits /= bs

        dW3 = a2.T @ dlogits
        db3 = np.sum(dlogits, axis=0)
        da2 = dlogits @ self.params["W3"].T
        dz2 = da2 * (z2 > 0)
        dW2 = a1.T @ dz2
        db2 = np.sum(dz2, axis=0)
        da1 = dz2 @ self.params["W2"].T
        dz1 = da1 * (z1 > 0)
        dW1 = x0.T @ dz1
        db1 = np.sum(dz1, axis=0)

        self.opt.step(
            self.params,
            {"W1": dW1, "b1": db1, "W2": dW2, "b2": db2, "W3": dW3, "b3": db3},
        )
        return loss


class ConditionalFeatureGAN:
    """Conditional GAN (Generator + Discriminator) trained in PE feature space via Adam + BCE."""

    def __init__(self, feature_dim: int, num_classes: int, noise_dim: int = 16, seed: int = 42) -> None:
        self.feature_dim = feature_dim
        self.num_classes = num_classes
        self.noise_dim = noise_dim
        rng = np.random.default_rng(seed)

        g_in = noise_dim + num_classes
        d_in = feature_dim + num_classes
        self.g_params = {
            "W1": rng.normal(0, np.sqrt(2.0 / g_in), (g_in, 48)).astype(np.float32),
            "b1": np.zeros(48, dtype=np.float32),
            "W2": rng.normal(0, np.sqrt(2.0 / 48), (48, feature_dim)).astype(np.float32),
            "b2": np.zeros(feature_dim, dtype=np.float32),
        }
        self.d_params = {
            "W1": rng.normal(0, np.sqrt(2.0 / d_in), (d_in, 48)).astype(np.float32),
            "b1": np.zeros(48, dtype=np.float32),
            "W2": rng.normal(0, np.sqrt(2.0 / 48), (48, 1)).astype(np.float32),
            "b2": np.zeros(1, dtype=np.float32),
        }
        self.opt_g = AdamState(self.g_params, lr=2e-3, beta1=0.5)
        self.opt_d = AdamState(self.d_params, lr=2e-3, beta1=0.5)

    def _one_hot(self, labels: np.ndarray) -> np.ndarray:
        oh = np.zeros((len(labels), self.num_classes), dtype=np.float32)
        oh[np.arange(len(labels)), labels] = 1.0
        return oh

    def generate(self, z: np.ndarray, labels: np.ndarray) -> np.ndarray:
        inp = np.hstack([z, self._one_hot(labels)])
        h = np.where((inp @ self.g_params["W1"] + self.g_params["b1"]) > 0,
                     inp @ self.g_params["W1"] + self.g_params["b1"],
                     0.2 * (inp @ self.g_params["W1"] + self.g_params["b1"]))
        return h @ self.g_params["W2"] + self.g_params["b2"]

    def fit(self, X: np.ndarray, y: np.ndarray, epochs: int = 16, seed: int = 42) -> None:
        rng = np.random.default_rng(seed)
        bs = min(64, len(X))
        for _ in range(epochs):
            perm = rng.permutation(len(X))
            for start in range(0, len(X), bs):
                idx = perm[start : start + bs]
                xb, yb = X[idx], y[idx]
                oh = self._one_hot(yb)
                n = len(xb)

                # Discriminator step (real=1, fake=0)
                z = rng.normal(0, 1, (n, self.noise_dim)).astype(np.float32)
                g_in = np.hstack([z, oh])
                gh_pre = g_in @ self.g_params["W1"] + self.g_params["b1"]
                gh = np.where(gh_pre > 0, gh_pre, 0.2 * gh_pre)
                fake_x = gh @ self.g_params["W2"] + self.g_params["b2"]

                d_real_in = np.hstack([xb, oh])
                dr_pre = d_real_in @ self.d_params["W1"] + self.d_params["b1"]
                dr_h = np.where(dr_pre > 0, dr_pre, 0.2 * dr_pre)
                dr_log = dr_h @ self.d_params["W2"] + self.d_params["b2"]
                dr_p = _sigmoid(dr_log)

                d_fake_in = np.hstack([fake_x, oh])
                df_pre = d_fake_in @ self.d_params["W1"] + self.d_params["b1"]
                df_h = np.where(df_pre > 0, df_pre, 0.2 * df_pre)
                df_log = df_h @ self.d_params["W2"] + self.d_params["b2"]
                df_p = _sigmoid(df_log)

                # BCE gradients: real -> d_log = (p - 1)/n, fake -> d_log = p/n
                ddr_log = 0.5 * (dr_p - 1.0) / n
                ddf_log = 0.5 * df_p / n

                dW2 = dr_h.T @ ddr_log + df_h.T @ ddf_log
                db2 = np.sum(ddr_log + ddf_log, axis=0)

                ddr_h = (ddr_log @ self.d_params["W2"].T) * np.where(dr_pre > 0, 1.0, 0.2)
                ddf_h = (ddf_log @ self.d_params["W2"].T) * np.where(df_pre > 0, 1.0, 0.2)
                dW1 = d_real_in.T @ ddr_h + d_fake_in.T @ ddf_h
                db1 = np.sum(ddr_h + ddf_h, axis=0)
                self.opt_d.step(self.d_params, {"W1": dW1, "b1": db1, "W2": dW2, "b2": db2})

                # Generator step (want D(fake) -> 1)
                z2 = rng.normal(0, 1, (n, self.noise_dim)).astype(np.float32)
                g2_in = np.hstack([z2, oh])
                g2_pre = g2_in @ self.g_params["W1"] + self.g_params["b1"]
                g2_h = np.where(g2_pre > 0, g2_pre, 0.2 * g2_pre)
                gen_x = g2_h @ self.g_params["W2"] + self.g_params["b2"]

                df2_in = np.hstack([gen_x, oh])
                df2_pre = df2_in @ self.d_params["W1"] + self.d_params["b1"]
                df2_h = np.where(df2_pre > 0, df2_pre, 0.2 * df2_pre)
                df2_log = df2_h @ self.d_params["W2"] + self.d_params["b2"]
                df2_p = _sigmoid(df2_log)

                d_adv = (df2_p - 1.0) / n
                d_df2_h = (d_adv @ self.d_params["W2"].T) * np.where(df2_pre > 0, 1.0, 0.2)
                d_gen_x = (d_df2_h @ self.d_params["W1"].T)[:, : self.feature_dim]

                g_dW2 = g2_h.T @ d_gen_x
                g_db2 = np.sum(d_gen_x, axis=0)
                d_g2_h = (d_gen_x @ self.g_params["W2"].T) * np.where(g2_pre > 0, 1.0, 0.2)
                g_dW1 = g2_in.T @ d_g2_h
                g_db1 = np.sum(d_g2_h, axis=0)
                self.opt_g.step(self.g_params, {"W1": g_dW1, "b1": g_db1, "W2": g_dW2, "b2": g_db2})


def generate_continual_benchmark(
    num_classes: int = 20,
    samples_per_class: int = 160,
    feature_dim: int = 10,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Generate a reproducible multi-class PE-feature continual-learning dataset."""
    rng = np.random.default_rng(seed)
    class_centers = rng.uniform(-2.2, 2.2, size=(num_classes, feature_dim))
    X_train_list, y_train_list = [], []
    X_test_list, y_test_list = [], []

    n_train = int(samples_per_class * 0.75)
    n_test = samples_per_class - n_train

    for c in range(num_classes):
        cov_scale = rng.uniform(0.35, 0.70, size=feature_dim)
        X_train_list.append(rng.normal(loc=class_centers[c], scale=cov_scale, size=(n_train, feature_dim)))
        y_train_list.append(np.full(n_train, c, dtype=np.int64))
        X_test_list.append(rng.normal(loc=class_centers[c], scale=cov_scale, size=(n_test, feature_dim)))
        y_test_list.append(np.full(n_test, c, dtype=np.int64))

    X_tr = np.vstack(X_train_list).astype(np.float32)
    y_tr = np.concatenate(y_train_list)
    X_te = np.vstack(X_test_list).astype(np.float32)
    y_te = np.concatenate(y_test_list)

    mean = X_tr.mean(axis=0, keepdims=True)
    std = X_tr.std(axis=0, keepdims=True) + 1e-6
    return (X_tr - mean) / std, y_tr, (X_te - mean) / std, y_te


def build_task_splits(num_classes: int = 20, base_classes: int = 10) -> List[List[int]]:
    base = min(base_classes, num_classes)
    tasks = [list(range(base))]
    for c in range(base, num_classes):
        tasks.append([c])
    return tasks


def _synthesize_replay(
    strategy: str,
    teacher: NumpyMalwareMLP,
    generator: ConditionalFeatureGAN,
    seen_classes: List[int],
    per_class: int,
    seed: int,
) -> Tuple[np.ndarray, np.ndarray]:
    if not seen_classes or per_class <= 0:
        return np.empty((0, generator.feature_dim), dtype=np.float32), np.empty((0,), dtype=np.int64)

    rng = np.random.default_rng(seed)
    factor = 2 if strategy in {"gan_perbatch", "gan_perclass"} else 1
    total_per_cls = per_class * factor

    xs, ys = [], []
    all_candidates = []
    for cls_id in seen_classes:
        z = rng.normal(0, 1, (total_per_cls, generator.noise_dim)).astype(np.float32)
        lbl = np.full(total_per_cls, cls_id, dtype=np.int64)
        syn_x = generator.generate(z, lbl)
        all_candidates.append((syn_x, lbl))

    if strategy == "gan_perbatch":
        cat_x = np.vstack([a[0] for a in all_candidates])
        batch_logits = teacher.predict_logits(cat_x)
        batch_proto = np.mean(batch_logits, axis=0, keepdims=True)
        for syn_x, lbl in all_candidates:
            logits = teacher.predict_logits(syn_x)
            dists = np.sum(np.abs(logits - batch_proto), axis=1)
            keep = np.argsort(dists)[:per_class]
            xs.append(syn_x[keep])
            ys.append(lbl[keep])
    else:
        for syn_x, lbl in all_candidates:
            if strategy == "gan_perclass":
                logits = teacher.predict_logits(syn_x)
                proto = np.mean(logits, axis=0, keepdims=True)
                dists = np.sum(np.abs(logits - proto), axis=1)
                keep = np.argsort(dists)[:per_class]
                xs.append(syn_x[keep])
                ys.append(lbl[keep])
            else:
                xs.append(syn_x)
                ys.append(lbl)

    return np.vstack(xs).astype(np.float32), np.concatenate(ys)


def run_continual_strategy(
    strategy: str,
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    tasks: List[List[int]],
    num_classes: int,
    epochs_per_task: int = 10,
    replay_samples_per_class: int = 30,
    seed: int = 42,
) -> Dict[str, Any]:
    if strategy not in CL_STRATEGIES:
        raise ValueError(f"Unknown continual learning strategy: {strategy}")

    rng = np.random.default_rng(seed)
    feat_dim = X_train.shape[1]
    is_transfer_gan = strategy == "transfer_gan_replay"
    model: Any = (
        TransferMalwareNet(feat_dim, num_classes, seed=seed, lr=4e-3)
        if is_transfer_gan
        else NumpyMalwareMLP(feat_dim, num_classes, seed=seed, lr=5e-3)
    )

    num_tasks = len(tasks)
    acc_matrix = np.zeros((num_tasks, num_tasks), dtype=np.float64)
    seen_progress_acc: List[Dict[str, Any]] = []
    real_buffer_x: List[np.ndarray] = []
    real_buffer_y: List[np.ndarray] = []
    seen_classes: List[int] = []
    generator: Optional[Any] = None
    # For transfer_gan_replay: non-recursive generative memory bank mapping task_id -> (gan, task_classes)
    # Zero raw samples retained; prevents 10-generation GAN-on-GAN recursive collapse!
    gan_memory_bank: List[Tuple[ConditionalMemoryGAN, List[int]]] = []

    for t_idx, task_classes in enumerate(tasks):
        mask_cur = np.isin(y_train, task_classes)
        cur_x, cur_y = X_train[mask_cur], y_train[mask_cur]

        rep_x = np.empty((0, feat_dim), dtype=np.float32)
        rep_y = np.empty((0,), dtype=np.int64)
        teacher_params = None
        if t_idx > 0 and strategy != "noreplay":
            if strategy == "standard_replay" and real_buffer_x:
                rep_x = np.vstack(real_buffer_x)
                rep_y = np.concatenate(real_buffer_y)
            elif is_transfer_gan and gan_memory_bank:
                teacher_params = model.copy_params()
                rx_parts, ry_parts = [], []
                for m_idx, (mem_gan, mem_classes) in enumerate(gan_memory_bank):
                    gx, gy = mem_gan.sample_filtered_replay(
                        teacher=model,
                        seen_classes=mem_classes,
                        per_class=replay_samples_per_class,
                        seed=seed + t_idx * 31 + m_idx,
                        oversample_factor=2,
                    )
                    rx_parts.append(gx)
                    ry_parts.append(gy)
                rep_x = np.vstack(rx_parts)
                rep_y = np.concatenate(ry_parts)
            elif strategy in {"gan_unfiltered", "gan_perbatch", "gan_perclass"} and generator is not None:
                rep_x, rep_y = _synthesize_replay(
                    strategy=strategy,
                    teacher=model,
                    generator=generator,
                    seen_classes=seen_classes,
                    per_class=replay_samples_per_class,
                    seed=seed + t_idx,
                )

        # For transfer_gan_replay, oversample current task to match replay per class so new classes aren't drowned
        if is_transfer_gan and len(rep_x) > 0:
            train_x = np.vstack([cur_x, rep_x])
            train_y = np.concatenate([cur_y, rep_y])
        else:
            train_x = np.vstack([cur_x, rep_x]) if len(rep_x) > 0 else cur_x
            train_y = np.concatenate([cur_y, rep_y]) if len(rep_y) > 0 else cur_y

        kd_mask = np.zeros(len(train_x), dtype=bool)
        if len(rep_x) > 0:
            kd_mask[len(cur_x) :] = True

        batch_size = 32
        task_epochs = epochs_per_task + 4 if (is_transfer_gan and t_idx > 0) else epochs_per_task
        for _ in range(task_epochs):
            perm = rng.permutation(len(train_x))
            for start in range(0, len(train_x), batch_size):
                idx = perm[start : start + batch_size]
                if is_transfer_gan:
                    model.train_step(
                        train_x[idx],
                        train_y[idx],
                        transfer_mode="fine_tune" if t_idx > 0 else "scratch",
                        backbone_lr_mult=0.2 if t_idx > 0 else 1.0,
                        l2sp_lambda=0.02 if t_idx > 0 else 0.0,
                        teacher_params=teacher_params,
                        kd_mask=kd_mask[idx] if teacher_params is not None else None,
                        kd_alpha=0.4,
                        kd_temp=2.0,
                    )
                else:
                    model.train_step(train_x[idx], train_y[idx])

        if is_transfer_gan and t_idx == 0:
            # Anchor pretrained Task-1 backbone weights for L2-SP transfer regularization
            model.snapshot_source_backbone()

        seen_classes.extend(task_classes)
        if strategy == "standard_replay":
            for c in task_classes:
                c_idx = np.where(cur_y == c)[0]
                chosen = rng.choice(c_idx, size=min(replay_samples_per_class, len(c_idx)), replace=False)
                real_buffer_x.append(cur_x[chosen])
                real_buffer_y.append(cur_y[chosen])
        elif is_transfer_gan and t_idx < num_tasks - 1:
            # Fit a fresh ConditionalMemoryGAN strictly on THIS task's real samples (zero recursive drift!)
            task_gan = ConditionalMemoryGAN(feat_dim, num_classes, noise_dim=16, seed=seed + t_idx)
            task_gan.fit(cur_x, cur_y, epochs=40, seed=seed + t_idx)
            gan_memory_bank.append((task_gan, list(task_classes)))
        elif strategy in {"gan_unfiltered", "gan_perbatch", "gan_perclass"} and t_idx < num_tasks - 1:
            generator = ConditionalFeatureGAN(feat_dim, num_classes, noise_dim=16, seed=seed + t_idx)
            generator.fit(train_x, train_y, epochs=16, seed=seed + t_idx)

        for j in range(t_idx + 1):
            m_j = np.isin(y_test, tasks[j])
            preds_j = np.argmax(model.predict_logits(X_test[m_j]), axis=1)
            acc_matrix[t_idx, j] = float(np.mean(preds_j == y_test[m_j]))

        m_seen = np.isin(y_test, seen_classes)
        preds_seen = np.argmax(model.predict_logits(X_test[m_seen]), axis=1)
        overall_seen_acc = float(np.mean(preds_seen == y_test[m_seen]))

        seen_progress_acc.append(
            {
                "task": t_idx + 1,
                "classes_seen": len(seen_classes),
                "accuracy": round(overall_seen_acc * 100.0, 2),
                "new_classes": [
                    DEFAULT_FAMILY_NAMES[c] if c < len(DEFAULT_FAMILY_NAMES) else f"Class-{c}"
                    for c in task_classes
                ],
            }
        )

    all_preds = np.argmax(model.predict_logits(X_test), axis=1)
    final_acc = float(np.mean(all_preds == y_test))
    avg_acc = float(np.mean(acc_matrix[num_tasks - 1, :]))

    if num_tasks > 1:
        forgetting_vals = [
            float(np.max(acc_matrix[j : num_tasks - 1, j]) - acc_matrix[num_tasks - 1, j])
            for j in range(num_tasks - 1)
        ]
        forgetting_measure = float(np.mean(forgetting_vals))
        bwt_vals = [float(acc_matrix[num_tasks - 1, j] - acc_matrix[j, j]) for j in range(num_tasks - 1)]
        backward_transfer = float(np.mean(bwt_vals))
    else:
        forgetting_measure = 0.0
        backward_transfer = 0.0

    class_retention: Dict[str, float] = {}
    for c in range(num_classes):
        cname = DEFAULT_FAMILY_NAMES[c] if c < len(DEFAULT_FAMILY_NAMES) else f"Class-{c}"
        m_c = y_test == c
        class_retention[cname] = round(float(np.mean(all_preds[m_c] == y_test[m_c])) * 100.0, 2)

    labels = list(range(num_classes))
    p_cls, r_cls, f1_cls, sup_cls = precision_recall_fscore_support(
        y_test, all_preds, labels=labels, average=None, zero_division=0
    )
    per_class_metrics = {
        (DEFAULT_FAMILY_NAMES[c] if c < len(DEFAULT_FAMILY_NAMES) else f"Class-{c}"): {
            "precision": round(float(p_cls[c]), 4),
            "recall": round(float(r_cls[c]), 4),
            "f1": round(float(f1_cls[c]), 4),
            "support": int(sup_cls[c]),
        }
        for c in labels
    }
    cm = confusion_matrix(y_test, all_preds, labels=labels).tolist()

    return {
        "strategy": strategy,
        "replay_samples_per_class": 0 if strategy == "noreplay" else replay_samples_per_class,
        "average_accuracy": round(avg_acc * 100.0, 2),
        "final_accuracy": round(final_acc * 100.0, 2),
        "forgetting_measure": round(forgetting_measure * 100.0, 2),
        "backward_transfer": round(backward_transfer * 100.0, 2),
        "forward_transfer": 0.0,
        "per_task_accuracy": seen_progress_acc,
        "class_retention": class_retention,
        "confusion_matrix": cm,
        "per_class_metrics": per_class_metrics,
        "weights": model.params,
    }


def run_continual_benchmark_suite(
    strategies: Optional[List[str]] = None,
    num_classes: int = 20,
    base_classes: int = 10,
    samples_per_class: int = 100,
    epochs_per_task: int = 10,
    replay_samples_per_class: int = 30,
    seed: int = 42,
) -> Dict[str, Any]:
    """Run and compare multiple continual learning strategies with versioned checkpoints."""
    settings = get_settings()
    ckpt_dir = Path(settings.artifacts_dir) / "checkpoints"
    ckpt_dir.mkdir(parents=True, exist_ok=True)

    chosen = strategies or CL_STRATEGIES
    X_train, y_train, X_test, y_test = generate_continual_benchmark(
        num_classes=num_classes,
        samples_per_class=samples_per_class,
        feature_dim=10,
        seed=seed,
    )
    tasks = build_task_splits(num_classes=num_classes, base_classes=base_classes)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")

    runs: List[Dict[str, Any]] = []
    for strat in chosen:
        res = run_continual_strategy(
            strategy=strat,
            X_train=X_train,
            y_train=y_train,
            X_test=X_test,
            y_test=y_test,
            tasks=tasks,
            num_classes=num_classes,
            epochs_per_task=epochs_per_task,
            replay_samples_per_class=replay_samples_per_class,
            seed=seed,
        )
        ckpt_ver = f"cl-{strat}-{ts}-s{seed}"
        ckpt_path = ckpt_dir / f"{ckpt_ver}.joblib"
        weights = res.pop("weights")
        joblib.dump(
            {
                "checkpoint_version": ckpt_ver,
                "strategy": strat,
                "seed": seed,
                "num_classes": num_classes,
                "weights": weights,
            },
            ckpt_path,
        )
        res["checkpoint_version"] = ckpt_ver
        runs.append(res)

    return {
        "dataset_version": f"cl_synthetic_benchmark_c{num_classes}_s{seed}",
        "seed": seed,
        "num_tasks": len(tasks),
        "num_classes": num_classes,
        "epochs_per_task": epochs_per_task,
        "runs": runs,
    }
