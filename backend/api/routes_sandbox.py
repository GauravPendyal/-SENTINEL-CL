"""Safe remote Cuckoo / CAPE sandbox integration endpoints."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..integrations.sandbox import (
    check_sandbox_health,
    get_sandbox_status,
    poll_sandbox_submission,
    submit_sample_to_sandbox,
)
from ..models import SandboxSubmission, User
from ..schemas import SandboxSubmitRequest
from ..security.auth import UserRole
from .deps import client_ip_from, get_current_user, record_audit_log, require_role

router = APIRouter(prefix="/api/sandbox", tags=["sandbox"])


def _serialize_submission(s: SandboxSubmission) -> dict:
    return {
        "id": s.id,
        "sample_id": s.sample_id,
        "scan_id": s.scan_id,
        "provider": s.provider,
        "external_job_id": s.external_job_id,
        "status": s.status,
        "submitted_by": s.submitted_by,
        "behavioral_summary": json.loads(s.behavioral_summary_json) if s.behavioral_summary_json else None,
        "process_tree": json.loads(s.process_tree_json) if s.process_tree_json else None,
        "file_modifications": json.loads(s.file_modifications_json) if s.file_modifications_json else None,
        "registry_modifications": json.loads(s.registry_modifications_json) if s.registry_modifications_json else None,
        "network_activity": json.loads(s.network_activity_json) if s.network_activity_json else None,
        "error_message": s.error_message,
        "submitted_at": s.submitted_at.isoformat() if s.submitted_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
    }


@router.get("/status")
def sandbox_status(_user: Optional[User] = Depends(get_current_user)):
    return get_sandbox_status()


@router.get("/health")
async def sandbox_health(_user: Optional[User] = Depends(get_current_user)):
    return await check_sandbox_health()


@router.get("/submissions")
def list_submissions(
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    rows = db.query(SandboxSubmission).order_by(SandboxSubmission.submitted_at.desc()).limit(30).all()
    return {"submissions": [_serialize_submission(r) for r in rows]}


@router.post("/submit")
async def submit_sandbox(
    req: SandboxSubmitRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    sub = await submit_sample_to_sandbox(db, req.scan_id, submitted_by=user.email if user else "local")
    record_audit_log(db, "sandbox_submit", user=user, resource_type="sandbox_submission", resource_id=sub.id, ip_address=client_ip_from(request))
    return _serialize_submission(sub)


@router.post("/submissions/{submission_id}/poll")
async def poll_sandbox(
    submission_id: str,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    sub = await poll_sandbox_submission(db, submission_id)
    return _serialize_submission(sub)
