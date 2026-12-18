"""Incident Report export endpoints (structured JSON and ReportLab PDF)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..models import User
from ..services.report_service import build_json_report, build_pdf_report
from .deps import get_current_user

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/{scan_id}/json")
def export_json_report(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Export machine-readable JSON incident report."""
    return build_json_report(db, scan_id)


@router.get("/{scan_id}/pdf")
def export_pdf_report(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Export formatted PDF incident report."""
    pdf_bytes = build_pdf_report(db, scan_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sentinel_report_scan_{scan_id}.pdf"'},
    )
