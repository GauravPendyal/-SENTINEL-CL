"""File upload, static analysis, scan execution, and scan history endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..models import Scan, User
from ..schemas import ScanListItem, ScanRequest
from ..security.auth import UserRole
from ..services.scan_service import analyze_metadata_only, format_scan_detail, upload_and_analyze_file
from .deps import client_ip_from, get_current_user, record_audit_log, require_role

router = APIRouter(tags=["scanner"])


@router.post("/api/scans/upload", status_code=status.HTTP_200_OK)
async def upload_and_scan(
    request: Request,
    file: UploadFile = File(...),
    analysis_mode: str = Form(default="auto"),
    strategy: str = Form(default="perclass"),
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Upload a binary/artifact via multipart/form-data, compute real SHA-256, parse PE metadata, and classify."""
    raw_bytes = await file.read()
    detail = upload_and_analyze_file(
        db=db,
        raw_bytes=raw_bytes,
        filename=file.filename,
        content_type=file.content_type,
        analysis_mode=analysis_mode,
        strategy=strategy,
        user_id=user.id if user else None,
    )
    record_audit_log(
        db,
        "scan_upload",
        user=user,
        resource_type="scan",
        resource_id=str(detail["id"]),
        ip_address=client_ip_from(request),
        details={"sha256": detail["sha256"], "mode": detail["analysis_mode"], "verdict": detail["verdict"]},
    )
    return detail


@router.post("/api/scan", status_code=status.HTTP_200_OK)
def scan_metadata(
    req: ScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Analyze manually supplied static feature metadata (deterministic; no random jitter)."""
    detail = analyze_metadata_only(db, req.model_dump(), user_id=user.id if user else None)
    record_audit_log(
        db,
        "scan_metadata",
        user=user,
        resource_type="scan",
        resource_id=str(detail["id"]),
        ip_address=client_ip_from(request),
        details={"mode": detail["analysis_mode"], "verdict": detail["verdict"]},
    )
    return detail


@router.get("/api/scans", response_model=List[ScanListItem])
def list_scans(
    skip: int = 0,
    limit: int = 50,
    verdict: Optional[str] = None,
    mode: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Return paginated scan history with bounded limit (max 100)."""
    safe_limit = max(1, min(limit, 100))
    safe_skip = max(0, skip)
    q = db.query(Scan)
    if verdict:
        q = q.filter(Scan.verdict == verdict)
    if mode:
        q = q.filter(Scan.analysis_mode == mode)
    return q.order_by(Scan.created_at.desc(), Scan.id.desc()).offset(safe_skip).limit(safe_limit).all()


@router.get("/api/scans/{scan_id}")
def get_scan_detail(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Return complete scan intelligence detail including PE sections, imports, IOCs, XAI, and stages."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return format_scan_detail(db, scan)


@router.delete("/api/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ADMIN)),
):
    """Delete a scan record (admin only)."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    db.delete(scan)
    db.commit()
    record_audit_log(db, "scan_delete", user=user, resource_type="scan", resource_id=str(scan_id), ip_address=client_ip_from(request))
