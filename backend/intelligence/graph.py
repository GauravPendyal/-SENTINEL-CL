"""Threat relationship graph construction and provenance-aware querying."""

from __future__ import annotations

import json
import math
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ..models import ExtractedIndicator, SampleRelationship, Scan, ThreatIntelRecord


def _cosine_similarity(a: List[float], b: List[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def record_scan_relationships(db: Session, scan: Scan) -> None:
    """
    Create provenance-tracked graph relationships for a completed scan:
    - belongs_to_family (only if family is known, not None/Unknown)
    - associated_technique (MITRE ATT&CK)
    - shares_indicator (between scans sharing an extracted IOC)
    - similar_feature_profile (deterministic cosine similarity >= 0.96 over normalized static features)
    """
    src_id = f"scan:{scan.id}"

    if scan.threat_family and scan.threat_family not in {"None", "Unknown / Unclassified"}:
        db.add(
            SampleRelationship(
                source_type="scan",
                source_id=src_id,
                target_type="family",
                target_id=scan.threat_family,
                relationship_type="belongs_to_family",
                weight=round((scan.confidence or 50.0) / 100.0, 3),
                provenance=f"classification:{scan.analysis_mode}:{scan.model_version or 'unknown'}",
                evidence_json=json.dumps({"verdict": scan.verdict, "confidence": scan.confidence}),
            )
        )

    # Link indicators & cross-sample shared indicators
    indicators = db.query(ExtractedIndicator).filter(ExtractedIndicator.scan_id == scan.id).all()
    for ind in indicators[:60]:
        rel_type = "associated_technique" if ind.indicator_type == "mitre_technique" else "observed_indicator"
        tgt_type = "mitre_technique" if ind.indicator_type == "mitre_technique" else f"indicator:{ind.indicator_type}"
        db.add(
            SampleRelationship(
                source_type="scan",
                source_id=src_id,
                target_type=tgt_type,
                target_id=ind.value,
                relationship_type=rel_type,
                weight=ind.confidence or 0.8,
                provenance=f"static_extraction:scan_{scan.id}",
                evidence_json=json.dumps({"category": ind.category}),
            )
        )

        # Find other scans sharing this exact non-API/non-generic indicator
        if ind.indicator_type in {"domain", "ip", "url", "registry_key", "file_path"}:
            peers = (
                db.query(ExtractedIndicator.scan_id)
                .filter(
                    ExtractedIndicator.indicator_type == ind.indicator_type,
                    ExtractedIndicator.value == ind.value,
                    ExtractedIndicator.scan_id != scan.id,
                )
                .distinct()
                .limit(10)
                .all()
            )
            for (peer_scan_id,) in peers:
                db.add(
                    SampleRelationship(
                        source_type="scan",
                        source_id=src_id,
                        target_type="scan",
                        target_id=f"scan:{peer_scan_id}",
                        relationship_type="shares_indicator",
                        weight=0.85,
                        provenance=f"shared_{ind.indicator_type}:{ind.value}",
                        evidence_json=json.dumps(
                            {
                                "indicator_type": ind.indicator_type,
                                "value": ind.value,
                                "note": "Shared static indicator only; does not by itself prove same threat actor.",
                            }
                        ),
                    )
                )

    # Deterministic feature-profile similarity against recent scans
    cur_vec = [
        (scan.entropy or 0.0) / 8.0,
        min((scan.api_calls or 0) / 500.0, 1.0),
        min((scan.imports_count or 0) / 100.0, 1.0),
        min((scan.sections_count or 0) / 15.0, 1.0),
        min((scan.strings_count or 0) / 1000.0, 1.0),
    ]
    recent = (
        db.query(Scan)
        .filter(Scan.id != scan.id)
        .order_by(Scan.id.desc())
        .limit(30)
        .all()
    )
    for other in recent:
        other_vec = [
            (other.entropy or 0.0) / 8.0,
            min((other.api_calls or 0) / 500.0, 1.0),
            min((other.imports_count or 0) / 100.0, 1.0),
            min((other.sections_count or 0) / 15.0, 1.0),
            min((other.strings_count or 0) / 1000.0, 1.0),
        ]
        sim = _cosine_similarity(cur_vec, other_vec)
        if sim >= 0.97:
            db.add(
                SampleRelationship(
                    source_type="scan",
                    source_id=src_id,
                    target_type="scan",
                    target_id=f"scan:{other.id}",
                    relationship_type="similar_feature_profile",
                    weight=round(sim, 4),
                    provenance="cosine_static_features_v1",
                    evidence_json=json.dumps({"cosine_similarity": round(sim, 4)}),
                )
            )

    db.commit()


def build_threat_graph(
    db: Session,
    search: Optional[str] = None,
    relationship_type: Optional[str] = None,
    limit: int = 120,
) -> Dict[str, Any]:
    """Return nodes and provenance-annotated edges for the Threat Relationship Graph."""
    query = db.query(SampleRelationship)
    if relationship_type:
        query = query.filter(SampleRelationship.relationship_type == relationship_type)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            (SampleRelationship.source_id.ilike(term))
            | (SampleRelationship.target_id.ilike(term))
            | (SampleRelationship.provenance.ilike(term))
        )

    rels = query.order_by(SampleRelationship.id.desc()).limit(limit).all()

    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []

    # Preload scan metadata for rich node labels
    scan_ids = set()
    for r in rels:
        for t, i in ((r.source_type, r.source_id), (r.target_type, r.target_id)):
            if t == "scan" and i.startswith("scan:"):
                try:
                    scan_ids.add(int(i.split(":", 1)[1]))
                except ValueError:
                    pass
    scan_map = {s.id: s for s in db.query(Scan).filter(Scan.id.in_(scan_ids)).all()} if scan_ids else {}

    def _ensure_node(ntype: str, nid: str) -> str:
        key = f"{ntype}::{nid}"
        if key in nodes:
            return key
        label = nid
        meta: Dict[str, Any] = {"type": ntype}
        if ntype == "scan" and nid.startswith("scan:"):
            try:
                sid = int(nid.split(":", 1)[1])
                sc = scan_map.get(sid)
                if sc:
                    label = sc.filename
                    meta.update(
                        {
                            "scan_id": sc.id,
                            "sha256": sc.sha256,
                            "verdict": sc.verdict,
                            "risk_level": sc.risk_level,
                            "threat_family": sc.threat_family,
                        }
                    )
            except ValueError:
                pass
        nodes[key] = {"id": key, "raw_id": nid, "type": ntype, "label": label, "meta": meta}
        return key

    for r in rels:
        src_key = _ensure_node(r.source_type, r.source_id)
        tgt_key = _ensure_node(r.target_type, r.target_id)
        edges.append(
            {
                "id": r.id,
                "source": src_key,
                "target": tgt_key,
                "relationship_type": r.relationship_type,
                "weight": r.weight,
                "provenance": r.provenance,
                "evidence": json.loads(r.evidence_json) if r.evidence_json else {},
            }
        )

    # Also include external ThreatIntelRecord links if matching search
    ti_q = db.query(ThreatIntelRecord).filter(ThreatIntelRecord.status == "ok")
    if search:
        ti_q = ti_q.filter(ThreatIntelRecord.indicator_value.ilike(f"%{search.strip()}%"))
    for ti in ti_q.order_by(ThreatIntelRecord.id.desc()).limit(25).all():
        src_key = _ensure_node("indicator", ti.indicator_value)
        tgt_key = _ensure_node("external_intel", f"{ti.provider}:{ti.verdict or 'observed'}")
        edges.append(
            {
                "id": f"ti-{ti.id}",
                "source": src_key,
                "target": tgt_key,
                "relationship_type": "external_intel_reference",
                "weight": 0.9,
                "provenance": f"ti:{ti.provider}:{ti.retrieved_at.isoformat() if ti.retrieved_at else ''}",
                "evidence": {"summary": ti.summary, "provenance_url": ti.provenance_url},
            }
        )

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
    }
