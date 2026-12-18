"""Staged malware analysis & classification workflow service."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ..analysis.file_id import identify_bytes
from ..analysis.hashing import compute_hashes, compute_metadata_fingerprint
from ..analysis.indicators import extract_indicators_and_mitre
from ..analysis.pe_parser import analyze_pe_bytes
from ..core.config import get_settings
from ..core.exceptions import SentinelError
from ..intelligence.graph import record_scan_relationships
from ..ml.classifier import model_registry
from ..ml.features import extract_feature_dict
from ..ml.heuristic import evaluate_heuristic
from ..models import ExtractedIndicator, Sample, Scan
from ..security.validation import safe_storage_path, sanitize_filename, validate_upload_metadata


def _select_classification(
    requested_mode: str,
    features: Dict[str, float],
    pe_meta: Dict[str, Any] | None,
    extra_notes: List[str],
) -> Dict[str, Any]:
    """Run either Mode A (heuristic) or Mode B (ml_inference), never misrepresenting one as the other."""
    mode = (requested_mode or "auto").lower()
    if mode == "ml_inference":
        return model_registry.predict(features, pe_meta=pe_meta, extra_notes=extra_notes)
    if mode == "heuristic":
        res = evaluate_heuristic(features, pe_meta=pe_meta)
        if extra_notes:
            res["limitations"].extend(extra_notes)
        return res
    if mode == "auto":
        if model_registry.has_active_model():
            return model_registry.predict(features, pe_meta=pe_meta, extra_notes=extra_notes)
        res = evaluate_heuristic(features, pe_meta=pe_meta)
        res["limitations"].insert(
            0,
            "No trained ML model artifact is active; automatically fell back to Mode A (static heuristic).",
        )
        if extra_notes:
            res["limitations"].extend(extra_notes)
        return res
    raise SentinelError(f"Unsupported analysis_mode '{requested_mode}'.", status_code=400, code="invalid_mode")


def _stage(name: str, status: str, detail: str, t0: float) -> Dict[str, Any]:
    return {
        "stage": name,
        "status": status,
        "detail": detail,
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


def upload_and_analyze_file(
    db: Session,
    raw_bytes: bytes,
    filename: Optional[str],
    content_type: Optional[str],
    analysis_mode: str = "auto",
    strategy: str = "perclass",
    user_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute the full 11-stage binary upload, extraction, classification, and persistence pipeline."""
    settings = get_settings()
    stages: List[Dict[str, Any]] = []

    # 1. File ingestion & validation
    t0 = time.perf_counter()
    clean_name = validate_upload_metadata(filename, content_type, len(raw_bytes), settings.max_upload_bytes)
    stages.append(_stage("File Ingestion", "success", f"Accepted {clean_name} ({len(raw_bytes)} bytes)", t0))

    # 2. File identification (magic bytes)
    t0 = time.perf_counter()
    ident = identify_bytes(raw_bytes, clean_name)
    id_status = "warning" if (ident.is_pe and not ident.has_pe_signature) else "success"
    stages.append(_stage("File Identification", id_status, f"{ident.file_type} ({ident.detected_mime}) — {ident.details}", t0))

    # 3. Cryptographic hashing
    t0 = time.perf_counter()
    hashes = compute_hashes(raw_bytes)
    stages.append(_stage("File Hashing", "success", f"SHA-256: {hashes['sha256'][:16]}...", t0))

    # 4. Static & PE feature extraction
    t0 = time.perf_counter()
    pe_meta = analyze_pe_bytes(raw_bytes, is_pe_candidate=ident.is_pe)
    extra_notes: List[str] = []
    if ident.is_pe and pe_meta["pe_valid"]:
        stages.append(
            _stage(
                "PE Extraction",
                "success",
                f"Parsed {pe_meta['sections_count']} sections, {pe_meta['imports_count']} DLLs, {pe_meta['api_calls']} APIs",
                t0,
            )
        )
    elif ident.is_pe and not pe_meta["pe_valid"]:
        err = pe_meta.get("pe_error") or "Malformed PE header"
        extra_notes.append(err)
        stages.append(_stage("PE Extraction", "warning", f"Malformed PE detected: {err}", t0))
    else:
        extra_notes.append(f"Non-PE file ({ident.file_type}); PE-specific header/import fields are zero.")
        stages.append(_stage("PE Extraction", "unavailable", f"Non-PE format ({ident.file_type}); extracted entropy & strings only", t0))

    # 5. Indicator & MITRE extraction
    t0 = time.perf_counter()
    ioc_bundle = extract_indicators_and_mitre(pe_meta)
    stages.append(
        _stage(
            "Indicator Extraction",
            "success",
            f"Extracted {len(ioc_bundle['indicators'])} IOCs and {len(ioc_bundle['mitre_techniques'])} MITRE mappings",
            t0,
        )
    )

    # 6. Feature validation
    t0 = time.perf_counter()
    features, feat_notes = extract_feature_dict(pe_meta)
    extra_notes.extend(feat_notes)
    stages.append(_stage("Feature Validation", "success", "Validated canonical 10-feature static vector", t0))

    # 7-10. Classification, calibration, risk, family, explanation
    t0 = time.perf_counter()
    cls_result = _select_classification(analysis_mode, features, pe_meta=pe_meta, extra_notes=extra_notes)
    stages.append(
        _stage(
            "Classification & XAI",
            "success",
            f"Mode={cls_result['analysis_mode']} ({cls_result['model_version']}), Verdict={cls_result['verdict']}",
            t0,
        )
    )

    # Optional safe sample storage (disabled by default)
    storage_rel: Optional[str] = None
    retention_exp: Optional[datetime] = None
    if settings.retain_uploaded_samples:
        quarantine_dir = settings.storage_dir / "quarantine"
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        rel_name = f"{hashes['sha256']}.quarantine"
        target = safe_storage_path(settings.storage_dir, f"quarantine/{rel_name}")
        if not target.exists():
            target.write_bytes(raw_bytes)
        storage_rel = f"quarantine/{rel_name}"
        retention_exp = datetime.now(timezone.utc) + timedelta(days=settings.sample_retention_days)

    # 11. Database persistence (Sample metadata separate from raw sample bytes)
    t0 = time.perf_counter()
    sample = db.query(Sample).filter(Sample.sha256 == hashes["sha256"]).first()
    pe_summary_store = {k: v for k, v in pe_meta.items() if k != "strings_sample"}
    pe_summary_store["strings_preview"] = pe_meta.get("strings_sample", [])[:40]
    if sample is None:
        sample = Sample(
            sha256=hashes["sha256"],
            md5=hashes["md5"],
            sha1=hashes["sha1"],
            file_size=len(raw_bytes),
            file_type=ident.file_type,
            mime_type=ident.detected_mime,
            original_filename=clean_name,
            is_pe=ident.is_pe,
            pe_valid=bool(pe_meta["pe_valid"]),
            storage_path=storage_rel,
            retention_expires_at=retention_exp,
            pe_metadata_json=json.dumps(pe_summary_store),
        )
        db.add(sample)
        db.flush()
    else:
        sample.last_seen_at = datetime.now(timezone.utc)
        if storage_rel and not sample.storage_path:
            sample.storage_path = storage_rel
            sample.retention_expires_at = retention_exp

    scan = Scan(
        sample_id=sample.id,
        user_id=user_id,
        filename=clean_name,
        sha256=hashes["sha256"],
        entropy=features["entropy"],
        api_calls=int(features["api_calls"]),
        imports_count=int(features["imports_count"]),
        sections_count=int(features["sections_count"]),
        strings_count=int(features["strings_count"]),
        file_size=int(features["file_size"]),
        analysis_mode=cls_result["analysis_mode"],
        model_version=cls_result["model_version"],
        verdict=cls_result["verdict"],
        predicted_class=cls_result["predicted_class"],
        confidence=cls_result["confidence"],
        uncertainty_score=cls_result["uncertainty_score"],
        risk_score=cls_result["risk_score"],
        risk_level=cls_result["risk_level"],
        threat_family=cls_result["threat_family"],
        strategy=strategy,
        explanation=cls_result["explanation"],
        calibrated_probs_json=json.dumps(cls_result["calibrated_probabilities"]) if cls_result["calibrated_probabilities"] else None,
        feature_contributions_json=json.dumps(cls_result["feature_contributions"]),
        stages_json=json.dumps(stages),
        evidence_json=json.dumps(cls_result["evidence"]),
        limitations_json=json.dumps(cls_result["limitations"]),
        mitre_techniques_json=json.dumps(ioc_bundle["mitre_techniques"]),
        pe_metadata_json=json.dumps(pe_summary_store),
    )
    db.add(scan)
    db.flush()

    for ind in ioc_bundle["indicators"]:
        db.add(
            ExtractedIndicator(
                sample_id=sample.id,
                scan_id=scan.id,
                indicator_type=ind["indicator_type"],
                value=ind["value"],
                category=ind["category"],
                confidence=ind["confidence"],
                source=ind["source"],
            )
        )

    db.commit()
    db.refresh(scan)

    # Update stage list with persistence success
    stages.append(_stage("Database Persistence", "success", f"Saved scan #{scan.id} & sample {sample.id[:8]}", t0))
    scan.stages_json = json.dumps(stages)
    db.commit()

    record_scan_relationships(db, scan)

    return format_scan_detail(db, scan)


def analyze_metadata_only(
    db: Session,
    payload: Dict[str, Any],
    user_id: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Analyze manually provided feature metadata (compatibility endpoint POST /api/scan).
    Clearly labels input as metadata-only (no binary bytes hashed or parsed).
    """
    clean_name = sanitize_filename(payload.get("filename"))
    features, feat_notes = extract_feature_dict(payload)
    extra_notes = [
        "Submitted as metadata-only feature payload; raw file bytes were not uploaded or hashed.",
        *feat_notes,
    ]
    requested_mode = payload.get("analysis_mode", "auto")
    strategy = payload.get("strategy", "perclass")

    cls_result = _select_classification(requested_mode, features, pe_meta=None, extra_notes=extra_notes)
    fp = compute_metadata_fingerprint(json.dumps({"filename": clean_name, "features": features}, sort_keys=True))

    stages = [
        {"stage": "Metadata Validation", "status": "success", "detail": f"Validated manual features for {clean_name}", "duration_ms": 0.2},
        {"stage": "Binary Hashing & PE Parsing", "status": "unavailable", "detail": "Metadata-only submission; no raw bytes provided", "duration_ms": 0.0},
        {"stage": "Classification & XAI", "status": "success", "detail": f"Mode={cls_result['analysis_mode']} ({cls_result['model_version']})", "duration_ms": 1.0},
    ]

    scan = Scan(
        sample_id=None,
        user_id=user_id,
        filename=clean_name,
        sha256=fp,
        entropy=features["entropy"],
        api_calls=int(features["api_calls"]),
        imports_count=int(features["imports_count"]),
        sections_count=int(features["sections_count"]),
        strings_count=int(features["strings_count"]),
        file_size=int(features["file_size"]),
        analysis_mode=cls_result["analysis_mode"],
        model_version=cls_result["model_version"],
        verdict=cls_result["verdict"],
        predicted_class=cls_result["predicted_class"],
        confidence=cls_result["confidence"],
        uncertainty_score=cls_result["uncertainty_score"],
        risk_score=cls_result["risk_score"],
        risk_level=cls_result["risk_level"],
        threat_family=cls_result["threat_family"],
        strategy=strategy,
        explanation=cls_result["explanation"],
        calibrated_probs_json=json.dumps(cls_result["calibrated_probabilities"]) if cls_result["calibrated_probabilities"] else None,
        feature_contributions_json=json.dumps(cls_result["feature_contributions"]),
        stages_json=json.dumps(stages),
        evidence_json=json.dumps(cls_result["evidence"]),
        limitations_json=json.dumps(cls_result["limitations"]),
        mitre_techniques_json=json.dumps([]),
        pe_metadata_json=None,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    record_scan_relationships(db, scan)
    return format_scan_detail(db, scan)


def format_scan_detail(db: Session, scan: Scan) -> Dict[str, Any]:
    """Serialize a Scan row with full metadata, XAI, stages, indicators, and sample info."""
    sample = db.query(Sample).filter(Sample.id == scan.sample_id).first() if scan.sample_id else None
    indicators = db.query(ExtractedIndicator).filter(ExtractedIndicator.scan_id == scan.id).all()

    return {
        "id": scan.id,
        "sample_id": scan.sample_id,
        "filename": scan.filename,
        "sha256": scan.sha256 or "",
        "md5": sample.md5 if sample else None,
        "sha1": sample.sha1 if sample else None,
        "file_type": sample.file_type if sample else "metadata_only",
        "mime_type": sample.mime_type if sample else None,
        "is_pe": sample.is_pe if sample else False,
        "pe_valid": sample.pe_valid if sample else False,
        "analysis_mode": scan.analysis_mode or "heuristic",
        "model_version": scan.model_version or "heuristic-rules-v2",
        "verdict": scan.verdict,
        "predicted_class": scan.predicted_class or "unknown",
        "confidence": scan.confidence or 0.0,
        "uncertainty_score": scan.uncertainty_score,
        "risk_score": scan.risk_score or 0.0,
        "risk_level": scan.risk_level or "Unknown",
        "threat_family": scan.threat_family or "Unknown / Unclassified",
        "strategy": scan.strategy or "perclass",
        "explanation": scan.explanation or "",
        "entropy": scan.entropy or 0.0,
        "api_calls": scan.api_calls or 0,
        "imports_count": scan.imports_count or 0,
        "sections_count": scan.sections_count or 0,
        "strings_count": scan.strings_count or 0,
        "file_size": scan.file_size or 0,
        "calibrated_probabilities": json.loads(scan.calibrated_probs_json) if scan.calibrated_probs_json else None,
        "feature_contributions": json.loads(scan.feature_contributions_json) if scan.feature_contributions_json else [],
        "stages": json.loads(scan.stages_json) if scan.stages_json else [],
        "evidence": json.loads(scan.evidence_json) if scan.evidence_json else [],
        "limitations": json.loads(scan.limitations_json) if scan.limitations_json else [],
        "mitre_techniques": json.loads(scan.mitre_techniques_json) if scan.mitre_techniques_json else [],
        "pe_metadata": json.loads(scan.pe_metadata_json) if scan.pe_metadata_json else None,
        "indicators": [
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "category": ind.category,
                "confidence": ind.confidence,
                "source": ind.source,
            }
            for ind in indicators
        ],
        "created_at": scan.created_at,
    }
