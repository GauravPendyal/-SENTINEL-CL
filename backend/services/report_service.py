"""Incident Report Generator producing structured JSON and ReportLab PDF reports."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from ..core.exceptions import SentinelError
from ..models import ExtractedIndicator, SandboxSubmission, Scan, ThreatIntelRecord
from .scan_service import format_scan_detail


def build_json_report(db: Session, scan_id: int) -> Dict[str, Any]:
    """Build a complete machine-readable incident report for *scan_id*."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise SentinelError("Scan not found.", status_code=404, code="scan_not_found")

    detail = format_scan_detail(db, scan)
    ti_records: List[Dict[str, Any]] = []
    if detail["sha256"]:
        rows = db.query(ThreatIntelRecord).filter(ThreatIntelRecord.indicator_value == detail["sha256"]).all()
        ti_records = [
            {
                "provider": r.provider,
                "status": r.status,
                "verdict": r.verdict,
                "summary": r.summary,
                "provenance_url": r.provenance_url,
                "retrieved_at": r.retrieved_at.isoformat() if r.retrieved_at else None,
            }
            for r in rows
        ]

    sandbox_rows = db.query(SandboxSubmission).filter(SandboxSubmission.scan_id == scan_id).all()
    sandbox_list = [
        {
            "id": sb.id,
            "provider": sb.provider,
            "status": sb.status,
            "behavioral_summary": json.loads(sb.behavioral_summary_json) if sb.behavioral_summary_json else None,
            "submitted_at": sb.submitted_at.isoformat() if sb.submitted_at else None,
        }
        for sb in sandbox_rows
    ]

    history = (
        db.query(Scan)
        .filter(Scan.sha256 == detail["sha256"])
        .order_by(Scan.created_at.desc())
        .limit(10)
        .all()
        if detail["sha256"]
        else []
    )

    return {
        "report_schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": "SENTINEL-CL",
        "model_version": detail["model_version"],
        "analysis_mode": detail["analysis_mode"],
        "sample_metadata": {
            "sample_id": detail["sample_id"],
            "filename": detail["filename"],
            "file_size": detail["file_size"],
            "file_type": detail["file_type"],
            "mime_type": detail["mime_type"],
            "is_pe": detail["is_pe"],
            "pe_valid": detail["pe_valid"],
        },
        "hashes": {
            "sha256": detail["sha256"],
            "sha1": detail["sha1"],
            "md5": detail["md5"],
        },
        "classification": {
            "verdict": detail["verdict"],
            "predicted_class": detail["predicted_class"],
            "risk_score": detail["risk_score"],
            "risk_level": detail["risk_level"],
            "confidence": detail["confidence"],
            "uncertainty_score": detail["uncertainty_score"],
            "threat_family": detail["threat_family"],
            "calibrated_probabilities": detail["calibrated_probabilities"],
            "explanation": detail["explanation"],
        },
        "explainability": detail["feature_contributions"],
        "static_analysis": {
            "entropy": detail["entropy"],
            "sections_count": detail["sections_count"],
            "imports_count": detail["imports_count"],
            "api_calls": detail["api_calls"],
            "strings_count": detail["strings_count"],
            "pe_metadata": detail["pe_metadata"],
        },
        "indicators": detail["indicators"],
        "mitre_attack": detail["mitre_techniques"],
        "threat_intelligence": ti_records,
        "sandbox_submissions": sandbox_list,
        "analysis_history": [
            {
                "scan_id": h.id,
                "verdict": h.verdict,
                "analysis_mode": h.analysis_mode,
                "model_version": h.model_version,
                "created_at": h.created_at.isoformat() if h.created_at else None,
            }
            for h in history
        ],
        "evidence": detail["evidence"],
        "limitations_and_disclaimers": detail["limitations"] + [
            "Automated static/ML outputs must be corroborated by qualified SOC analysts before containment actions."
        ],
    }


def build_pdf_report(db: Session, scan_id: int) -> bytes:
    """Render a professional PDF incident report using ReportLab."""
    report = build_json_report(db, scan_id)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=LETTER, leftMargin=0.65 * inch, rightMargin=0.65 * inch, topMargin=0.6 * inch, bottomMargin=0.6 * inch)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleDark", parent=styles["Title"], fontSize=18, textColor=colors.HexColor("#0F172A"), spaceAfter=6)
    h2 = ParagraphStyle("H2Dark", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#0284C7"), spaceBefore=12, spaceAfter=4)
    body = ParagraphStyle("BodyDark", parent=styles["BodyText"], fontSize=9.5, leading=13, textColor=colors.HexColor("#1E293B"))
    mono = ParagraphStyle("MonoDark", parent=styles["Code"], fontSize=8, leading=11, textColor=colors.HexColor("#334155"))

    elements: List[Any] = []
    elements.append(Paragraph(f"SENTINEL-CL Incident Analysis Report (Scan #{scan_id})", title_style))
    elements.append(Paragraph(f"Generated: {report['generated_at']} | Mode: {report['analysis_mode']} | Model: {report['model_version']}", mono))
    elements.append(Spacer(1, 10))

    # Summary Table
    cls = report["classification"]
    meta = report["sample_metadata"]
    hashes = report["hashes"]
    summary_rows = [
        ["Field", "Value"],
        ["Filename", str(meta["filename"])],
        ["File Type / Size", f"{meta['file_type']} ({meta['file_size']} bytes)"],
        ["SHA-256", hashes["sha256"] or "N/A"],
        ["Verdict", f"{cls['verdict']} ({cls['risk_level']} risk, score {cls['risk_score']}/100)"],
        ["Confidence / Uncertainty", f"{cls['confidence']}% / {cls['uncertainty_score']}"],
        ["Threat Family", str(cls["threat_family"])],
    ]
    tbl = Table(summary_rows, colWidths=[1.8 * inch, 5.2 * inch])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#F1F5F9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    elements.append(tbl)

    elements.append(Paragraph("Classification Explanation", h2))
    elements.append(Paragraph(cls["explanation"] or "No explanation recorded.", body))

    elements.append(Paragraph("Top Feature Contributions (Explainability)", h2))
    feat_rows = [["Feature", "Value", "Contribution", "Direction"]]
    for fc in (report["explainability"] or [])[:8]:
        feat_rows.append([str(fc.get("label")), f"{fc.get('value', 0):.2f}", str(fc.get("contribution")), str(fc.get("direction"))])
    if len(feat_rows) > 1:
        ft = Table(feat_rows, colWidths=[2.4 * inch, 1.2 * inch, 1.4 * inch, 2.0 * inch])
        ft.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ]))
        elements.append(ft)
    else:
        elements.append(Paragraph("No feature contributions recorded.", body))

    elements.append(Paragraph("MITRE ATT&CK Mappings & Indicators", h2))
    if report["mitre_attack"]:
        for m in report["mitre_attack"][:10]:
            elements.append(Paragraph(f"• <b>{m.get('id')}</b> {m.get('name')} ({m.get('tactic')}) — {m.get('evidence', '')}", body))
    else:
        elements.append(Paragraph("No MITRE ATT&CK mappings derived from static indicators.", body))

    elements.append(Paragraph("External Threat Intelligence References", h2))
    if report["threat_intelligence"]:
        for ti in report["threat_intelligence"]:
            elements.append(Paragraph(f"• [{ti['provider']}] {ti['status']} — {ti['summary']}", body))
    else:
        elements.append(Paragraph("No external threat intelligence lookups attached to this sample.", body))

    elements.append(Paragraph("Limitations & Disclaimers", h2))
    for lim in report["limitations_and_disclaimers"]:
        elements.append(Paragraph(f"• {lim}", body))

    doc.build(elements)
    return buf.getvalue()
