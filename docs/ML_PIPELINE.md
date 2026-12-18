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
- **Mode B (`ml_inference`)**: Implemented in `backend/ml/classifier.py`. Requires a validated `.joblib` artifact registered in `model_versions` with matching `feature_schema_version` and SHA-256 checksum. Uses `CalibratedClassifierCV` (Platt sigmoid or isotonic) for `benign`, `suspicious`, `malware`, plus a calibrated family classifier.

## 3. Uncertainty & Explainability

- **Unknown / Unclassified Gate**: When top risk probability `< 0.45` or margin between top two classes `< 0.08`, verdict becomes `Unknown / Unclassified`. When family classifier top probability `< 0.45`, family becomes `Unknown / Unclassified`.
- **SHAP Integration (`backend/ml/explainability.py`)**: Uses `shap.TreeExplainer` on the companion `RandomForestClassifier` to report signed per-feature attributions (`risk_increasing` vs `risk_decreasing`).

## 4. Evaluation Metrics (`backend/ml/evaluation.py`)

Every training run persists an `EvaluationRun` row containing held-out test metrics:
- Accuracy, Macro Precision, Macro Recall, Macro F1, Weighted F1
- Multi-class OVR ROC-AUC & PR-AUC
- Calibration: Brier Score & Expected Calibration Error (ECE, 10 bins)
- Security error rates: False Positive Rate (FPR) & False Negative Rate (FNR)
- Full per-class breakdown and confusion matrix
