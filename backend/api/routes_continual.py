"""Continual Learning & GAN Generative Replay Observatory endpoints."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..ml.continual import CL_STRATEGIES, run_continual_benchmark_suite
from ..models import ReplayExperiment, TrainingExperiment, User
from ..schemas import ContinualRunRequest
from ..security.auth import UserRole
from .deps import client_ip_from, get_current_user, record_audit_log, require_role

router = APIRouter(prefix="/api/continual", tags=["continual-learning"])


def _serialize_experiment(exp: TrainingExperiment, runs: list[ReplayExperiment]) -> dict:
    return {
        "id": exp.id,
        "name": exp.name,
        "dataset_version": exp.dataset_version,
        "seed": exp.seed,
        "num_tasks": exp.num_tasks,
        "num_classes": exp.num_classes,
        "epochs_per_task": exp.epochs_per_task,
        "status": exp.status,
        "config": json.loads(exp.config_json) if exp.config_json else {},
        "summary": json.loads(exp.summary_json) if exp.summary_json else {},
        "created_by": exp.created_by,
        "created_at": exp.created_at.isoformat() if exp.created_at else None,
        "runs": [
            {
                "id": r.id,
                "strategy": r.strategy,
                "replay_samples_per_class": r.replay_samples_per_class,
                "average_accuracy": r.average_accuracy,
                "final_accuracy": r.final_accuracy,
                "forgetting_measure": r.forgetting_measure,
                "backward_transfer": r.backward_transfer,
                "forward_transfer": r.forward_transfer,
                "per_task_accuracy": json.loads(r.per_task_accuracy_json),
                "class_retention": json.loads(r.class_retention_json),
                "confusion_matrix": json.loads(r.confusion_matrix_json) if r.confusion_matrix_json else None,
                "per_class_metrics": json.loads(r.per_class_metrics_json) if r.per_class_metrics_json else None,
                "checkpoint_version": r.checkpoint_version,
            }
            for r in runs
        ],
    }


@router.get("/experiments")
def list_experiments(
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Return stored continual learning experiments (never fabricated)."""
    exps = db.query(TrainingExperiment).order_by(TrainingExperiment.created_at.desc()).limit(30).all()
    out = []
    for e in exps:
        runs = db.query(ReplayExperiment).filter(ReplayExperiment.experiment_id == e.id).all()
        out.append(_serialize_experiment(e, runs))
    return {"strategies_supported": CL_STRATEGIES, "experiments": out}


@router.get("/experiments/{exp_id}")
def get_experiment(
    exp_id: str,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Return full continual learning experiment detail including forgetting curves & confusion matrices."""
    exp = db.query(TrainingExperiment).filter(TrainingExperiment.id == exp_id).first()
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found.")
    runs = db.query(ReplayExperiment).filter(ReplayExperiment.experiment_id == exp.id).all()
    return _serialize_experiment(exp, runs)


@router.post("/run")
def run_experiment(
    req: ContinualRunRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Execute a genuine PyTorch continual-learning + GAN generative replay benchmark and store results."""
    invalid = [s for s in req.strategies if s not in CL_STRATEGIES]
    if invalid:
        raise HTTPException(status_code=400, detail=f"Unsupported strategies: {invalid}")

    suite = run_continual_benchmark_suite(
        strategies=req.strategies,
        num_classes=req.num_classes,
        base_classes=req.base_classes,
        samples_per_class=req.samples_per_class,
        epochs_per_task=req.epochs_per_task,
        replay_samples_per_class=req.replay_samples_per_class,
        seed=req.seed,
    )

    best_run = max(suite["runs"], key=lambda r: r["final_accuracy"])
    summary = {
        "best_strategy": best_run["strategy"],
        "best_final_accuracy": best_run["final_accuracy"],
        "best_average_accuracy": best_run["average_accuracy"],
        "lowest_forgetting": min(r["forgetting_measure"] for r in suite["runs"]),
    }

    exp = TrainingExperiment(
        name=req.name,
        dataset_version=suite["dataset_version"],
        seed=req.seed,
        num_tasks=suite["num_tasks"],
        num_classes=suite["num_classes"],
        epochs_per_task=suite["epochs_per_task"],
        status="completed",
        config_json=json.dumps(req.model_dump()),
        summary_json=json.dumps(summary),
        created_by=user.email if user else "local",
    )
    db.add(exp)
    db.flush()

    saved_runs = []
    for r in suite["runs"]:
        rr = ReplayExperiment(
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
        db.add(rr)
        saved_runs.append(rr)

    db.commit()
    db.refresh(exp)

    record_audit_log(
        db,
        "continual_experiment_run",
        user=user,
        resource_type="training_experiment",
        resource_id=exp.id,
        ip_address=client_ip_from(request),
        details=summary,
    )
    return _serialize_experiment(exp, saved_runs)
