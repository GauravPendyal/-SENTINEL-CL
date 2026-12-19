# Continual Learning & Generative Replay Observatory

## 1. Problem Addressed

Sequential training of malware classifiers across incremental tasks causes **catastrophic forgetting**: weights optimized for newly introduced malware families overwrite decision boundaries for earlier families.

## 2. Implemented Strategies (`backend/ml/continual.py`)

All five strategies are executed on identical seeded task splits using a 3-layer ReLU MLP (`input_dim -> 32 -> 16 -> num_classes`, Cross-Entropy loss, Adam optimizer) and a Conditional Feature GAN (`Generator` + `Discriminator`, LeakyReLU, BCE loss, Adam):

1. `noreplay`: Sequential fine-tuning on current task data only (catastrophic forgetting baseline).
2. `standard_replay`: Small exemplar memory buffer of real past feature vectors (`replay_samples_per_class` per class).
3. `gan_unfiltered`: Conditional GAN synthesizes past-class feature vectors without logit filtering.
4. `gan_perbatch`: Oversamples 2x GAN candidates and retains samples closest in L1 distance to the teacher's batch mean logit vector.
5. `gan_perclass`: Oversamples 2x GAN candidates and retains samples closest in L1 distance to each class's prototype mean logit vector.
6. `transfer_gan_replay`: Uses `TransferMalwareNet` (`10 -> 64 -> 32 -> 16 -> num_classes`) with Task-1 pretrained backbone anchoring (L2-SP regularization + differential backbone LR), a **non-recursive task-keyed `ConditionalMemoryGAN` memory bank** (feature matching + label smoothing + L1 prototype filtering, eliminating recursive GAN-on-GAN collapse while storing zero raw past samples), and Knowledge Distillation (`T=2.0`) on replayed GAN samples.

## 3. Evaluation Metrics Tracked

- **Average Accuracy**: Mean final accuracy across all incremental tasks `1..T`.
- **Final Accuracy**: Overall accuracy across all `N` classes at the end of task `T`.
- **Forgetting Measure**: Mean over past tasks `j < T` of `(max peak accuracy on task j - final accuracy on task j)`.
- **Backward Transfer (BWT)**: Mean change `R[T, j] - R[j, j]` measuring positive/negative retroactive impact on old tasks.
- **Task Progression & Class Retention**: Per-task cumulative accuracy curve and final per-class accuracy, confusion matrix, and per-class precision/recall/F1.

## 4. Checkpoints & Reproducibility

Every run records `dataset_version`, `seed`, `num_tasks`, `num_classes`, `epochs_per_task`, and saves a versioned checkpoint under `artifacts/checkpoints/<checkpoint_version>.joblib`.
