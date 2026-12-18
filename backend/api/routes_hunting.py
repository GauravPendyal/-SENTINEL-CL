"""Threat Hunting Workbench and Investigation Case management endpoints."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..intelligence.hunting import hunt_samples
from ..models import InvestigationCase, InvestigationNote, User
from ..schemas import CaseCreateRequest, CaseNoteRequest, CaseUpdateRequest
from ..security.auth import UserRole
from .deps import client_ip_from, get_current_user, record_audit_log, require_role

router = APIRouter(tags=["hunting"])


@router.get("/api/hunting/search")
def hunting_search(
    q: Optional[str] = None,
    sha256: Optional[str] = None,
    filename: Optional[str] = None,
    family: Optional[str] = None,
    file_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    indicator_type: Optional[str] = None,
    indicator_value: Optional[str] = None,
    mitre_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Search scans, samples, IOCs, and MITRE ATT&CK mappings."""
    return hunt_samples(
        db=db,
        q=q,
        sha256=sha256,
        filename=filename,
        family=family,
        file_type=file_type,
        risk_level=risk_level,
        indicator_type=indicator_type,
        indicator_value=indicator_value,
        mitre_id=mitre_id,
        skip=skip,
        limit=limit,
    )


def _serialize_case(c: InvestigationCase, notes: list[InvestigationNote]) -> dict:
    return {
        "id": c.id,
        "title": c.title,
        "description": c.description,
        "severity": c.severity,
        "status": c.status,
        "created_by": c.created_by,
        "sample_ids": json.loads(c.sample_ids_json) if c.sample_ids_json else [],
        "tags": json.loads(c.tags_json) if c.tags_json else [],
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
        "notes": [
            {
                "id": n.id,
                "scan_id": n.scan_id,
                "author_email": n.author_email,
                "content": n.content,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in notes
        ],
    }


@router.get("/api/cases")
def list_cases(
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """List investigation cases with note counts."""
    cases = db.query(InvestigationCase).order_by(InvestigationCase.created_at.desc()).limit(50).all()
    out = []
    for c in cases:
        notes = db.query(InvestigationNote).filter(InvestigationNote.case_id == c.id).order_by(InvestigationNote.created_at.asc()).all()
        out.append(_serialize_case(c, notes))
    return {"cases": out}


@router.post("/api/cases", status_code=status.HTTP_201_CREATED)
def create_case(
    req: CaseCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Create a new threat investigation case."""
    case = InvestigationCase(
        title=req.title.strip(),
        description=(req.description or "").strip(),
        severity=req.severity,
        status="open",
        created_by=user.email if user else "local",
        sample_ids_json=json.dumps(req.sample_ids),
        tags_json=json.dumps(req.tags),
    )
    db.add(case)
    db.commit()
    db.refresh(case)
    record_audit_log(db, "case_create", user=user, resource_type="case", resource_id=case.id, ip_address=client_ip_from(request))
    return _serialize_case(case, [])


@router.get("/api/cases/{case_id}")
def get_case(
    case_id: str,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    case = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found.")
    notes = db.query(InvestigationNote).filter(InvestigationNote.case_id == case.id).order_by(InvestigationNote.created_at.asc()).all()
    return _serialize_case(case, notes)


@router.patch("/api/cases/{case_id}")
def update_case(
    case_id: str,
    req: CaseUpdateRequest,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    case = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found.")
    if req.status is not None:
        case.status = req.status
    if req.severity is not None:
        case.severity = req.severity
    if req.sample_ids is not None:
        case.sample_ids_json = json.dumps(req.sample_ids)
    if req.tags is not None:
        case.tags_json = json.dumps(req.tags)
    db.commit()
    db.refresh(case)
    notes = db.query(InvestigationNote).filter(InvestigationNote.case_id == case.id).order_by(InvestigationNote.created_at.asc()).all()
    return _serialize_case(case, notes)


@router.post("/api/cases/{case_id}/notes", status_code=status.HTTP_201_CREATED)
def add_case_note(
    case_id: str,
    req: CaseNoteRequest,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    case = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found.")
    note = InvestigationNote(
        case_id=case.id,
        scan_id=req.scan_id,
        author_id=user.id if user else None,
        author_email=user.email if user else "local",
        content=req.content.strip(),
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return {
        "id": note.id,
        "case_id": note.case_id,
        "scan_id": note.scan_id,
        "author_email": note.author_email,
        "content": note.content,
        "created_at": note.created_at.isoformat() if note.created_at else None,
    }
