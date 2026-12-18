"""Health, overview analytics, safe configuration, and audit log endpoints."""

from __future__ import annotations

import json
from typing import List, Optional

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..integrations.sandbox import get_sandbox_status
from ..integrations.threat_intel import get_provider_statuses
from ..ml.classifier import model_registry
from ..models import AuditLog, EvaluationRun, InvestigationCase, ModelVersion, Scan, TrainingExperiment, User
from ..schemas import AuditLogItem
from ..security.auth import UserRole
from .deps import get_current_user, require_role

router = APIRouter(tags=["system"])


@router.get("/health")
def health_check():
    """Liveness probe."""
    return {
        "status": "ok",
        "service": "SENTINEL-CL",
        "active_model": model_registry.active_model.version if model_registry.active_model else None,
        "classification_mode": "ml_inference" if model_registry.has_active_model() else "heuristic",
    }


@router.get("/api/overview")
def get_overview(
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Real operational overview metrics computed strictly from database records."""
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    malware_count = db.query(func.count(Scan.id)).filter(Scan.verdict == "Malware Detected").scalar() or 0
    suspicious_count = db.query(func.count(Scan.id)).filter(Scan.verdict == "Suspicious File").scalar() or 0
    clean_count = db.query(func.count(Scan.id)).filter(Scan.verdict == "File is Clean").scalar() or 0
    unknown_count = db.query(func.count(Scan.id)).filter(Scan.verdict == "Unknown / Unclassified").scalar() or 0

    family_rows = (
        db.query(Scan.threat_family, func.count(Scan.id))
        .filter(Scan.threat_family.isnot(None), Scan.threat_family != "None")
        .group_by(Scan.threat_family)
        .order_by(func.count(Scan.id).desc())
        .limit(10)
        .all()
    )
    family_distribution = [{"family": fam, "count": cnt} for fam, cnt in family_rows]

    recent_scans = db.query(Scan).order_by(Scan.created_at.desc(), Scan.id.desc()).limit(8).all()
    recent_cases = db.query(InvestigationCase).order_by(InvestigationCase.created_at.desc()).limit(5).all()
    latest_exp = db.query(TrainingExperiment).order_by(TrainingExperiment.created_at.desc()).first()
    latest_eval = db.query(EvaluationRun).order_by(EvaluationRun.created_at.desc()).first()
    active_mv = db.query(ModelVersion).filter(ModelVersion.is_active == True).first()  # noqa: E712

    return {
        "kpis": {
            "total_scans": total_scans,
            "malware_detections": malware_count,
            "suspicious_samples": suspicious_count,
            "clean_samples": clean_count,
            "unknown_samples": unknown_count,
            "open_cases": db.query(func.count(InvestigationCase.id)).filter(InvestigationCase.status != "closed").scalar() or 0,
        },
        "model_health": {
            "active_version": model_registry.active_model.version if model_registry.active_model else None,
            "mode": "ml_inference" if model_registry.has_active_model() else "heuristic",
            "is_calibrated": active_mv.is_calibrated if active_mv else False,
            "latest_eval_accuracy": round(latest_eval.accuracy * 100, 2) if latest_eval else None,
            "latest_eval_f1": round(latest_eval.f1_macro * 100, 2) if latest_eval else None,
        },
        "latest_experiment": {
            "id": latest_exp.id,
            "name": latest_exp.name,
            "dataset_version": latest_exp.dataset_version,
            "num_tasks": latest_exp.num_tasks,
            "num_classes": latest_exp.num_classes,
            "summary": json.loads(latest_exp.summary_json) if latest_exp and latest_exp.summary_json else None,
            "created_at": latest_exp.created_at.isoformat() if latest_exp and latest_exp.created_at else None,
        } if latest_exp else None,
        "family_distribution": family_distribution,
        "recent_scans": [
            {
                "id": s.id,
                "filename": s.filename,
                "verdict": s.verdict,
                "risk_level": s.risk_level,
                "risk_score": s.risk_score,
                "analysis_mode": s.analysis_mode,
                "sha256": s.sha256,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in recent_scans
        ],
        "recent_investigations": [
            {
                "id": c.id,
                "title": c.title,
                "severity": c.severity,
                "status": c.status,
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
            for c in recent_cases
        ],
    }


@router.get("/api/settings/config")
def get_safe_settings(
    _user: Optional[User] = Depends(get_current_user),
):
    """Return non-secret configuration and integration status for the Settings view."""
    s = get_settings()
    return {
        "environment": s.env,
        "auth_required": s.auth_required,
        "max_upload_size_mb": s.max_upload_size_mb,
        "retain_uploaded_samples": s.retain_uploaded_samples,
        "sample_retention_days": s.sample_retention_days,
        "rate_limit_per_minute": s.rate_limit_per_minute,
        "upload_rate_limit_per_minute": s.upload_rate_limit_per_minute,
        "ai_provider_allow_external": s.ai_provider_allow_external,
        "openai_configured": bool(s.openai_api_key),
        "anthropic_configured": bool(s.anthropic_api_key),
        "threat_intel_providers": get_provider_statuses(),
        "sandbox": get_sandbox_status(),
    }


@router.get("/api/settings/audit-logs", response_model=List[AuditLogItem])
def list_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _admin: Optional[User] = Depends(require_role(UserRole.ADMIN)),
):
    """Return recent security audit log entries (admin only)."""
    return db.query(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(min(limit, 500)).all()
