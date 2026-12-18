"""Threat hunting search engine across scans, samples, IOCs, and ATT&CK techniques."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ..models import ExtractedIndicator, Sample, Scan


def hunt_samples(
    db: Session,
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
) -> Dict[str, Any]:
    """Execute structured multi-criteria threat hunting query over stored evidence."""
    query = db.query(Scan).outerjoin(Sample, Scan.sample_id == Sample.id)

    if sha256:
        query = query.filter(Scan.sha256.ilike(f"%{sha256.strip()}%"))
    if filename:
        query = query.filter(Scan.filename.ilike(f"%{filename.strip()}%"))
    if family:
        query = query.filter(Scan.threat_family.ilike(f"%{family.strip()}%"))
    if risk_level:
        query = query.filter(Scan.risk_level.ilike(risk_level.strip()))
    if file_type:
        query = query.filter(Sample.file_type.ilike(f"%{file_type.strip()}%"))
    if mitre_id:
        query = query.filter(Scan.mitre_techniques_json.ilike(f"%{mitre_id.strip()}%"))

    if indicator_type or indicator_value:
        ind_sub = db.query(ExtractedIndicator.scan_id)
        if indicator_type:
            ind_sub = ind_sub.filter(ExtractedIndicator.indicator_type == indicator_type.strip())
        if indicator_value:
            ind_sub = ind_sub.filter(ExtractedIndicator.value.ilike(f"%{indicator_value.strip()}%"))
        query = query.filter(Scan.id.in_(ind_sub))

    if q:
        term = f"%{q.strip()}%"
        ind_match = db.query(ExtractedIndicator.scan_id).filter(ExtractedIndicator.value.ilike(term))
        query = query.filter(
            (Scan.sha256.ilike(term))
            | (Scan.filename.ilike(term))
            | (Scan.threat_family.ilike(term))
            | (Scan.mitre_techniques_json.ilike(term))
            | (Scan.id.in_(ind_match))
        )

    total = query.count()
    rows: List[Scan] = (
        query.order_by(Scan.created_at.desc(), Scan.id.desc())
        .offset(skip)
        .limit(min(limit, 100))
        .all()
    )

    items = []
    for s in rows:
        ind_count = db.query(ExtractedIndicator).filter(ExtractedIndicator.scan_id == s.id).count()
        items.append(
            {
                "id": s.id,
                "sample_id": s.sample_id,
                "filename": s.filename,
                "sha256": s.sha256,
                "analysis_mode": s.analysis_mode,
                "model_version": s.model_version,
                "verdict": s.verdict,
                "risk_level": s.risk_level,
                "risk_score": s.risk_score,
                "confidence": s.confidence,
                "threat_family": s.threat_family,
                "indicators_count": ind_count,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
        )

    return {"total": total, "skip": skip, "limit": limit, "items": items}
