"""Bootstrap script to train, evaluate, activate TransferGAN + RF models, and run the 6-strategy CL suite."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.core.database import SessionLocal
from backend.ml.continual import run_continual_benchmark_suite
from backend.ml.training import (
    adapt_transfer_gan_model,
    train_and_evaluate_model,
    train_transfer_gan_model,
)
from backend.models import EvaluationRun, ModelVersion, ReplayExperiment, TrainingExperiment


def _save_model_version(db, res: dict, active: bool, run_type: str = "experimental_benchmark") -> ModelVersion:
    meta = {
        **res["metadata"],
        "artifact_sha256": res["artifact_sha256"],
        "family_classes": res["family_classes"],
    }
    existing = db.query(ModelVersion).filter(ModelVersion.version == res["version"]).first()
    if existing:
        if active:
            db.query(ModelVersion).update({ModelVersion.is_active: False})
            existing.is_active = True
        existing.artifact_path = res["artifact_path"]
        existing.classes_json = json.dumps(res["risk_classes"])
        existing.calibration_method = res["calibration_method"]
        existing.dataset_version = res["dataset_version"]
        existing.training_seed = res["training_seed"]
        existing.metadata_json = json.dumps(meta)
        db.commit()
        return existing

    if active:
        db.query(ModelVersion).update({ModelVersion.is_active: False})

    mv = ModelVersion(
        version=res["version"],
        model_type=res["model_type"],
        analysis_mode="ml_inference",
        artifact_path=res["artifact_path"],
        classes_json=json.dumps(res["risk_classes"]),
        is_active=active,
        is_calibrated=True,
        calibration_method=res["calibration_method"],
        dataset_version=res["dataset_version"],
        training_seed=res["training_seed"],
        metadata_json=json.dumps(meta),
    )
    db.add(mv)
    db.flush()

    ev = res["evaluation"]
    db.add(
        EvaluationRun(
            model_version_id=mv.id,
            model_version=mv.version,
            dataset_version=res["dataset_version"],
            run_type=run_type,
            accuracy=ev["accuracy"],
            precision_macro=ev["precision_macro"],
            recall_macro=ev["recall_macro"],
            f1_macro=ev["f1_macro"],
            f1_weighted=ev["f1_weighted"],
            roc_auc=ev["roc_auc"],
            pr_auc=ev["pr_auc"],
            brier_score=ev["brier_score"],
            ece=ev["ece"],
            fpr=ev["fpr"],
            fnr=ev["fnr"],
            per_class_json=json.dumps(ev["per_class"]),
            confusion_matrix_json=json.dumps(ev["confusion_matrix"]),
            sample_count=ev["sample_count"],
        )
    )
    db.commit()
    return mv


def main() -> None:
    db = SessionLocal()
    try:
        print("1. Training Calibrated Random Forest baseline (rf-cal-v1)...")
        rf_res = train_and_evaluate_model(seed=42, n_samples=1800, version_tag="rf-cal-v1")
        _save_model_version(db, rf_res, active=False)
        ev = rf_res["evaluation"]
        print(f"   RF acc={ev['accuracy']:.4f} macro_f1={ev['f1_macro']:.4f} roc_auc={ev['roc_auc']} ece={ev['ece']}")

        print("2. Training Transfer Learning + Conditional GAN Memory model (tgan-ft-v1)...")
        tgan_res = train_transfer_gan_model(
            seed=42, n_samples=1800, version_tag="tgan-ft-v1", transfer_mode="fine_tune"
        )
        _save_model_version(db, tgan_res, active=True)
        ev2 = tgan_res["evaluation"]
        print(
            f"   TransferGAN acc={ev2['accuracy']:.4f} macro_f1={ev2['f1_macro']:.4f} "
            f"roc_auc={ev2['roc_auc']} ece={ev2['ece']} temp={tgan_res['metadata']['temperature']}"
        )

        print("3. Running incremental TransferGAN adaptation using ONLY GAN memory replay (tgan-adapt1-v1)...")
        adapt_res = adapt_transfer_gan_model(
            Path(tgan_res["artifact_path"]),
            transfer_mode="fine_tune",
            new_samples=600,
            replay_per_class=80,
            epochs=18,
            seed=99,
            version_tag="tgan-adapt1-v1",
        )
        _save_model_version(db, adapt_res, active=True, run_type="transfer_adaptation")
        ev3 = adapt_res["evaluation"]
        print(
            f"   Adapted acc={ev3['accuracy']:.4f} macro_f1={ev3['f1_macro']:.4f} "
            f"prior_retention={adapt_res['prior_memory_retention_acc']:.4f} "
            f"gan_replay_used={adapt_res['gan_replay_samples']}"
        )

        print("4. Running 6-strategy Continual Learning & GAN Replay benchmark (20 classes, 11 tasks)...")
        suite = run_continual_benchmark_suite(
            num_classes=20,
            base_classes=10,
            samples_per_class=100,
            epochs_per_task=10,
            replay_samples_per_class=25,
            seed=42,
        )
        best_run = max(suite["runs"], key=lambda r: r["final_accuracy"])
        summary = {
            "best_strategy": best_run["strategy"],
            "best_final_accuracy": best_run["final_accuracy"],
            "best_average_accuracy": best_run["average_accuracy"],
            "lowest_forgetting": min(r["forgetting_measure"] for r in suite["runs"]),
        }
        exp = TrainingExperiment(
            name="CL-Transfer-GAN 20-Family Benchmark",
            dataset_version=suite["dataset_version"],
            seed=42,
            num_tasks=suite["num_tasks"],
            num_classes=suite["num_classes"],
            epochs_per_task=suite["epochs_per_task"],
            status="completed",
            config_json=json.dumps({"strategies": [r["strategy"] for r in suite["runs"]], "replay_samples_per_class": 25}),
            summary_json=json.dumps(summary),
            created_by="bootstrap_script",
        )
        db.add(exp)
        db.flush()

        for r in suite["runs"]:
            db.add(
                ReplayExperiment(
                    experiment_id=exp.id,
                    strategy=r["strategy"],
                    replay_samples_per_class=r["replay_samples_per_class"],
                    average_accuracy=r["average_accuracy"],
                    final_accuracy=r["final_accuracy"],
                    forgetting_measure=r["forgetting_measure"],
                    backward_transfer=r["backward_transfer"],
                    forward_transfer=r["forward_transfer"],
                    per_task_accuracy_json=json.dumps(r["per_task_accuracy"]),
                    class_retention_json=json.dumps(r["class_retention"]),
                    confusion_matrix_json=json.dumps(r["confusion_matrix"]),
                    per_class_metrics_json=json.dumps(r["per_class_metrics"]),
                    checkpoint_version=r["checkpoint_version"],
                )
            )
            print(
                f"   {r['strategy']:20s} final={r['final_accuracy']:5.2f}% "
                f"avg={r['average_accuracy']:5.2f}% forgetting={r['forgetting_measure']:5.2f}% "
                f"bwt={r['backward_transfer']:+6.2f}%"
            )

        db.commit()
        print("DONE! Summary:", summary)
    finally:
        db.close()


if __name__ == "__main__":
    main()
