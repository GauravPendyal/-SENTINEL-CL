"""ML model lifecycle, training, activation, and evaluation run endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..ml.classifier import model_registry
from ..ml.training import adapt_transfer_gan_model, train_and_evaluate_model, train_transfer_gan_model
from ..models import EvaluationRun, ModelVersion, User
from ..schemas import TrainModelRequest, TransferAdaptRequest
from ..security.auth import UserRole
from .deps import client_ip_from, get_current_user, record_audit_log, require_role

router = APIRouter(prefix="/api/ml", tags=["ml"])


@router.get("/models")
def list_models(
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """List all registered ML model versions with their latest evaluation metrics."""
    models = db.query(ModelVersion).order_by(ModelVersion.created_at.desc(), ModelVersion.id.desc()).all()
    items = []
    for mv in models:
        latest_eval = (
            db.query(EvaluationRun)
            .filter(EvaluationRun.model_version_id == mv.id)
            .order_by(EvaluationRun.created_at.desc())
            .first()
        )
        items.append(
            {
                "id": mv.id,
                "version": mv.version,
                "model_type": mv.model_type,
                "analysis_mode": mv.analysis_mode,
                "is_active": mv.is_active,
                "is_calibrated": mv.is_calibrated,
                "calibration_method": mv.calibration_method,
                "dataset_version": mv.dataset_version,
                "training_seed": mv.training_seed,
                "classes": json.loads(mv.classes_json) if mv.classes_json else [],
                "metadata": json.loads(mv.metadata_json) if mv.metadata_json else {},
                "created_at": mv.created_at.isoformat() if mv.created_at else None,
                "latest_evaluation": {
                    "id": latest_eval.id,
                    "accuracy": latest_eval.accuracy,
                    "precision_macro": latest_eval.precision_macro,
                    "recall_macro": latest_eval.recall_macro,
                    "f1_macro": latest_eval.f1_macro,
                    "f1_weighted": latest_eval.f1_weighted,
                    "roc_auc": latest_eval.roc_auc,
                    "pr_auc": latest_eval.pr_auc,
                    "brier_score": latest_eval.brier_score,
                    "ece": latest_eval.ece,
                    "fpr": latest_eval.fpr,
                    "fnr": latest_eval.fnr,
                } if latest_eval else None,
            }
        )
    return {
        "active_version": model_registry.active_model.version if model_registry.active_model else None,
        "models": items,
    }


@router.post("/train")
def train_model_endpoint(
    req: TrainModelRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Train, calibrate, evaluate, and persist a new reproducible ML model artifact."""
    if req.model_type == "transfer_gan_mlp":
        res = train_transfer_gan_model(
            seed=req.seed,
            n_samples=req.n_samples,
            version_tag=req.version_tag,
            transfer_mode=req.transfer_mode,
        )
    else:
        rf_cal = "isotonic" if req.calibration_method == "isotonic" else "sigmoid"
        res = train_and_evaluate_model(
            seed=req.seed,
            n_samples=req.n_samples,
            version_tag=req.version_tag,
            calibration_method=rf_cal,
        )

    if req.activate:
        db.query(ModelVersion).update({ModelVersion.is_active: False})

    meta = {**res["metadata"], "artifact_sha256": res["artifact_sha256"], "family_classes": res["family_classes"]}
    mv = ModelVersion(
        version=res["version"],
        model_type=res["model_type"],
        analysis_mode="ml_inference",
        artifact_path=res["artifact_path"],
        classes_json=json.dumps(res["risk_classes"]),
        is_active=req.activate,
        is_calibrated=True,
        calibration_method=res["calibration_method"],
        dataset_version=res["dataset_version"],
        training_seed=req.seed,
        metadata_json=json.dumps(meta),
    )
    db.add(mv)
    db.flush()

    ev = res["evaluation"]
    eval_row = EvaluationRun(
        model_version_id=mv.id,
        model_version=mv.version,
        dataset_version=res["dataset_version"],
        run_type="experimental_benchmark",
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
    db.add(eval_row)
    db.commit()
    db.refresh(mv)

    if req.activate:
        model_registry.load_artifact(mv.version, Path(mv.artifact_path), expected_sha256=res["artifact_sha256"])

    record_audit_log(
        db,
        "ml_model_train",
        user=user,
        resource_type="model_version",
        resource_id=mv.version,
        ip_address=client_ip_from(request),
        details={"model_type": mv.model_type, "accuracy": ev["accuracy"], "activated": req.activate},
    )

    return {
        "version": mv.version,
        "model_type": mv.model_type,
        "is_active": mv.is_active,
        "calibration_method": mv.calibration_method,
        "dataset_version": mv.dataset_version,
        "training_seed": mv.training_seed,
        "gan_memory_enabled": bool(meta.get("gan_memory_enabled", False)),
        "transfer_mode": meta.get("transfer_mode"),
        "evaluation": ev,
    }


@router.post("/transfer/adapt")
def adapt_transfer_model_endpoint(
    req: TransferAdaptRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Incrementally adapt a TransferGAN model using its internal GAN memory for prior classes."""
    base_mv = None
    if req.base_version:
        base_mv = db.query(ModelVersion).filter(ModelVersion.version == req.base_version).first()
    else:
        base_mv = (
            db.query(ModelVersion)
            .filter(ModelVersion.model_type == "TransferGANClassifier", ModelVersion.is_active == True)  # noqa: E712
            .first()
            or db.query(ModelVersion)
            .filter(ModelVersion.model_type == "TransferGANClassifier")
            .order_by(ModelVersion.created_at.desc())
            .first()
        )
    if not base_mv:
        raise HTTPException(
            status_code=404,
            detail="No TransferGANClassifier base model found. Train one via POST /api/ml/train (model_type='transfer_gan_mlp') first.",
        )

    try:
        res = adapt_transfer_gan_model(
            base_artifact_path=Path(base_mv.artifact_path),
            transfer_mode=req.transfer_mode,
            new_samples=req.new_samples,
            replay_per_class=req.replay_per_class,
            epochs=req.epochs,
            seed=req.seed,
            version_tag=req.version_tag,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if req.activate:
        db.query(ModelVersion).update({ModelVersion.is_active: False})

    meta = {**res["metadata"], "artifact_sha256": res["artifact_sha256"], "family_classes": res["family_classes"]}
    mv = ModelVersion(
        version=res["version"],
        model_type=res["model_type"],
        analysis_mode="ml_inference",
        artifact_path=res["artifact_path"],
        classes_json=json.dumps(res["risk_classes"]),
        is_active=req.activate,
        is_calibrated=True,
        calibration_method=res["calibration_method"],
        dataset_version=res["dataset_version"],
        training_seed=req.seed,
        metadata_json=json.dumps(meta),
    )
    db.add(mv)
    db.flush()

    ev = res["evaluation"]
    eval_row = EvaluationRun(
        model_version_id=mv.id,
        model_version=mv.version,
        dataset_version=res["dataset_version"],
        run_type="transfer_adaptation",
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
    db.add(eval_row)
    db.commit()
    db.refresh(mv)

    if req.activate:
        model_registry.load_artifact(mv.version, Path(mv.artifact_path), expected_sha256=res["artifact_sha256"])

    record_audit_log(
        db,
        "ml_transfer_adapt",
        user=user,
        resource_type="model_version",
        resource_id=mv.version,
        ip_address=client_ip_from(request),
        details={
            "parent_version": res["parent_version"],
            "prior_memory_retention_acc": res["prior_memory_retention_acc"],
            "gan_replay_samples": res["gan_replay_samples"],
        },
    )

    return {
        "version": mv.version,
        "parent_version": res["parent_version"],
        "is_active": mv.is_active,
        "transfer_mode": req.transfer_mode,
        "gan_replay_samples": res["gan_replay_samples"],
        "prior_memory_retention_acc": res["prior_memory_retention_acc"],
        "evaluation": ev,
    }


@router.post("/models/{version}/activate")
def activate_model(
    version: str,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Validate and load a registered model artifact as the active ML inference engine."""
    mv = db.query(ModelVersion).filter(ModelVersion.version == version).first()
    if not mv:
        raise HTTPException(status_code=404, detail="Model version not found.")

    meta = json.loads(mv.metadata_json) if mv.metadata_json else {}
    model_registry.load_artifact(mv.version, Path(mv.artifact_path), expected_sha256=meta.get("artifact_sha256"))
    db.query(ModelVersion).update({ModelVersion.is_active: False})
    mv.is_active = True
    db.commit()

    record_audit_log(db, "ml_model_activate", user=user, resource_type="model_version", resource_id=version, ip_address=client_ip_from(request))
    return {"status": "activated", "version": mv.version}


@router.get("/evaluations")
def list_evaluations(
    limit: int = 30,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """List persisted evaluation runs with confusion matrices and calibration metrics."""
    rows = db.query(EvaluationRun).order_by(EvaluationRun.created_at.desc(), EvaluationRun.id.desc()).limit(min(limit, 100)).all()
    return {
        "evaluations": [
            {
                "id": r.id,
                "model_version": r.model_version,
                "dataset_version": r.dataset_version,
                "run_type": r.run_type,
                "accuracy": r.accuracy,
                "precision_macro": r.precision_macro,
                "recall_macro": r.recall_macro,
                "f1_macro": r.f1_macro,
                "f1_weighted": r.f1_weighted,
                "roc_auc": r.roc_auc,
                "pr_auc": r.pr_auc,
                "brier_score": r.brier_score,
                "ece": r.ece,
                "fpr": r.fpr,
                "fnr": r.fnr,
                "per_class": json.loads(r.per_class_json),
                "confusion_matrix": json.loads(r.confusion_matrix_json),
                "sample_count": r.sample_count,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }
