"""Threat intelligence, malware family catalog, analytics, and threat relationship graph endpoints."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..integrations.threat_intel import get_provider_statuses, lookup_indicator
from ..intelligence.families import FAMILY_CATALOG
from ..intelligence.graph import build_threat_graph
from ..models import MalwareFamily, Scan, ThreatIntelRecord, User
from ..schemas import FamiliesResponse, TILookupRequest
from ..security.auth import UserRole
from .deps import client_ip_from, get_current_user, record_audit_log, require_role

router = APIRouter(tags=["intelligence"])


@router.get("/api/families", response_model=FamiliesResponse)
def list_families(db: Session = Depends(get_db)):
    """Return all 20 reference malware families."""
    rows = db.query(MalwareFamily).order_by(MalwareFamily.id.asc()).all()
    if rows:
        return {
            "families": [
                {
                    "id": r.id,
                    "name": r.name,
                    "cat": r.category,
                    "icon": r.icon or "",
                    "color": r.color or "#0EA5E9",
                    "desc": r.description,
                    "behavior": r.behavior,
                    "example": r.examples or "",
                    "mitre": json.loads(r.mitre_techniques_json) if r.mitre_techniques_json else [],
                    "task_order": r.task_order,
                }
                for r in rows
            ]
        }
    return {
        "families": [
            {
                "id": i + 1,
                "name": f["name"],
                "cat": f["cat"],
                "icon": f["icon"],
                "color": f["color"],
                "desc": f["desc"],
                "behavior": f["behavior"],
                "example": f["example"],
                "mitre": f["mitre"],
                "task_order": f["task_order"],
            }
            for i, f in enumerate(FAMILY_CATALOG)
        ]
    }


@router.get("/api/intel/providers")
def intel_providers(_user: Optional[User] = Depends(get_current_user)):
    """Report configuration status for external threat intelligence adapters."""
    return {"providers": get_provider_statuses()}


@router.post("/api/intel/lookup")
async def intel_lookup(
    req: TILookupRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(require_role(UserRole.ANALYST)),
):
    """Query configured threat intelligence providers with caching and provenance."""
    results = await lookup_indicator(db, req.indicator_type, req.indicator_value, req.providers)
    record_audit_log(
        db,
        "intel_lookup",
        user=user,
        resource_type=req.indicator_type,
        resource_id=req.indicator_value[:100],
        ip_address=client_ip_from(request),
    )
    return {
        "indicator_type": req.indicator_type,
        "indicator_value": req.indicator_value,
        "results": results,
    }


@router.get("/api/intel/analytics")
def intel_analytics(
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Compute real detection analytics from stored scans and TI records (no fabricated counts)."""
    scans = db.query(Scan).all()
    verdict_counts = Counter(s.verdict or "Unknown" for s in scans)
    family_counts = Counter(
        s.threat_family for s in scans if s.threat_family and s.threat_family != "None"
    )
    ext_counts = Counter(
        (Path(s.filename).suffix.lower() or "<none>") for s in scans
    )
    entropies = [s.entropy for s in scans if s.entropy is not None and s.verdict == "Malware Detected"]
    avg_mal_entropy = round(sum(entropies) / len(entropies), 2) if entropies else None

    daily_map: dict[str, dict[str, int]] = {}
    for s in scans:
        day = s.created_at.strftime("%Y-%m-%d") if s.created_at else "unknown"
        bucket = daily_map.setdefault(day, {"malware": 0, "suspicious": 0, "clean": 0, "unknown": 0})
        if s.verdict == "Malware Detected":
            bucket["malware"] += 1
        elif s.verdict == "Suspicious File":
            bucket["suspicious"] += 1
        elif s.verdict == "File is Clean":
            bucket["clean"] += 1
        else:
            bucket["unknown"] += 1

    recent_ti = db.query(ThreatIntelRecord).order_by(ThreatIntelRecord.retrieved_at.desc()).limit(20).all()

    return {
        "total_scans": len(scans),
        "verdict_counts": dict(verdict_counts),
        "avg_malware_entropy": avg_mal_entropy,
        "top_families": [{"name": k, "count": v} for k, v in family_counts.most_common(10)],
        "top_extensions": [{"ext": k, "count": v} for k, v in ext_counts.most_common(8)],
        "daily_trend": [{"date": d, **vals} for d, vals in sorted(daily_map.items())[-14:]],
        "recent_intel_records": [
            {
                "id": r.id,
                "indicator_type": r.indicator_type,
                "indicator_value": r.indicator_value,
                "provider": r.provider,
                "status": r.status,
                "verdict": r.verdict,
                "summary": r.summary,
                "provenance_url": r.provenance_url,
                "retrieved_at": r.retrieved_at.isoformat() if r.retrieved_at else None,
            }
            for r in recent_ti
        ],
    }


@router.get("/api/graph")
def threat_graph(
    search: Optional[str] = None,
    relationship_type: Optional[str] = None,
    limit: int = 120,
    db: Session = Depends(get_db),
    _user: Optional[User] = Depends(get_current_user),
):
    """Return provenance-tracked Threat Relationship Graph."""
    return build_threat_graph(db, search=search, relationship_type=relationship_type, limit=min(limit, 300))
