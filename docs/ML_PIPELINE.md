# SENTINEL-CL Machine Learning Pipeline

## 1. Canonical Feature Schema (`v1`)

1. `file_size`: Raw byte size
2. `entropy`: Overall Shannon entropy (0.0 – 8.0 bits/byte)
3. `imports_count`: Imported DLL count
4. `sections_count`: PE section header count
5. `api_calls`: Total imported API function count
6. `strings_count`: Extracted ASCII/UTF-16LE string count
7. `max_section_entropy`: Maximum per-section Shannon entropy
8. `rwx_sections_count`: Sections marked both `WRITE` and `EXEC`
9. `packed_section_count`: Sections with entropy >= 7.0
10. `suspicious_api_total`: Imported functions matching categorized high-risk Win32 APIs

All features are validated for finiteness and domain bounds (`backend/ml/features.py`) before inference.

## 2. Mode A vs. Mode B Separation

- **Mode A (`heuristic`)**: Implemented in `backend/ml/heuristic.py`. Deterministic rule points without randomness. Explicitly marks `calibrated_probabilities: null` and states rule-based limitations.
- **Mode B (`ml_inference`)**: Implemented in `backend/ml/classifier.py`, supporting two validated `.joblib` model architectures:
  1. **`TransferGANClassifier` (Default)**: Implemented in `backend/ml/transfer_gan.py` (pure NumPy Adam + Backprop). Pretrains a source backbone (`10 -> 64 -> 32`) on binary benign-vs-threat representations, transfers to both risk and threat-family heads (`frozen_backbone` or differential-LR `fine_tune` with L2-SP anchoring), attaches a `ConditionalMemoryGAN` memory keeper (label smoothing + feature matching + L1 prototype filtering) for incremental adaptation without storing raw samples, calibrates via post-hoc **Temperature Scaling**, and explains via signed **Integrated Gradients**.
  2. **`CalibratedRandomForest`**: Uses `CalibratedClassifierCV(RandomForestClassifier)` (Platt sigmoid or isotonic) with `shap.TreeExplainer` attributions.

## 3. Uncertainty & Explainability

- **Unknown / Unclassified Gate**: When top risk probability `< 0.45` or margin between top two classes `< 0.08`, verdict becomes `Unknown / Unclassified`. When family classifier top probability `< 0.45`, family becomes `Unknown / Unclassified`.
- **XAI Integration**: Uses signed **Integrated Gradients** for `TransferGANClassifier` and `shap.TreeExplainer` (`backend/ml/explainability.py`) for `CalibratedRandomForest`.

## 4. Incremental Adaptation (`POST /api/ml/transfer/adapt`)

Takes an active `TransferGANClassifier` artifact, generates past-class memory strictly from its internal `ConditionalMemoryGAN` (zero raw historical samples retained), mixes new target-domain samples, fine-tunes with L2-SP anchoring + Knowledge Distillation (`T=2.0`), updates the GAN memory bank, recalibrates temperature, and logs `prior_memory_retention_acc` alongside new-domain evaluation metrics.

## 4. Evaluation Metrics (`backend/ml/evaluation.py`)

Every training run persists an `EvaluationRun` row containing held-out test metrics:
- Accuracy, Macro Precision, Macro Recall, Macro F1, Weighted F1
- Multi-class OVR ROC-AUC & PR-AUC
- Calibration: Brier Score & Expected Calibration Error (ECE, 10 bins)
- Security error rates: False Positive Rate (FPR) & False Negative Rate (FNR)
- Full per-class breakdown and confusion matrix
