"""Context-aware AI Security Assistant service (evidence-grounded, safe fallback)."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.logging import get_logger
from ..models import ChatConversation, ChatLog, ChatMessage, Scan
from .scan_service import format_scan_detail

logger = get_logger("sentinel.services.chat")

SECURITY_KB: List[tuple[tuple[str, ...], str]] = [
    (
        ("ransomware", "encrypt"),
        "Observed Indicators for Ransomware: high section entropy (>=7.2), CryptoAPI/BCrypt imports, "
        "shadow-copy deletion commands, and mass file-rename behavior (MITRE T1486). "
        "Static analysis flags these traits; dynamic sandboxing confirms runtime encryption.",
    ),
    (
        ("entropy", "packed", "obfuscat"),
        "Shannon entropy measures byte randomness on a 0–8 bits/byte scale. Typical uncompressed PE code sections "
        "score 4.5–6.2; sections >=7.0 frequently indicate packing, compression, or encrypted payloads.",
    ),
    (
        ("forget", "catastrophic"),
        "Catastrophic forgetting happens when a neural network overwrites weights needed for earlier tasks while "
        "learning new classes sequentially. Continual learning metrics track Average Accuracy, Forgetting Measure, "
        "and Backward Transfer across incremental tasks.",
    ),
    (
        ("gan", "replay", "rehearsal"),
        "GAN generative replay trains a conditional Generator to synthesize past-class feature vectors so the classifier "
        "retains older malware families without storing raw malicious binaries. Logit-based filtering (per-class or "
        "per-batch L1 distance) rejects low-quality synthetic samples.",
    ),
    (
        ("continual", "incremental"),
        "SENTINEL-CL's Continual Learning Observatory benchmarks No Replay, Standard Exemplar Replay, "
        "Unfiltered GAN Replay, Per-Batch Logit Replay, and Per-Class Logit Replay on reproducible task splits.",
    ),
    (
        ("trojan", "rat", "backdoor"),
        "Trojans and RATs commonly import process-injection APIs (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread) "
        "and network C2 APIs (WSAStartup, WinHttpOpen). Presence of API imports is an observed static indicator, not proof of execution.",
    ),
    (
        ("api", "import", "win32"),
        "High-risk Win32 API categories include memory injection, process execution, registry persistence, "
        "network C2, cryptography, and anti-debugging. SENTINEL-CL extracts these directly from PE import tables via pefile.",
    ),
    (
        ("pe ", "portable executable", "section", "header"),
        "PE (Portable Executable) headers expose machine architecture, subsystem, compile timestamp, section permissions "
        "(e.g. RWX writable+executable sections), import/export tables, resources, and Authenticode directory metadata.",
    ),
    (
        ("shap", "explain", "xai"),
        "SENTINEL-CL uses TreeExplainer SHAP attributions for tree-based ML models (Mode B) and exact rule-point "
        "contributions for deterministic heuristic assessment (Mode A), reporting both direction and magnitude.",
    ),
]


def _kb_lookup(message: str) -> Optional[str]:
    """Fixed keyword lookup without Python boolean precedence bugs."""
    lower = message.lower()
    for keywords, answer in SECURITY_KB:
        if any(k in lower for k in keywords):
            return answer
    return None


def _summarize_scan_context(detail: Dict[str, Any]) -> Dict[str, Any]:
    """Build sanitized, evidence-only context summary for a scan (no secrets or raw binary bytes)."""
    return {
        "scan_id": detail["id"],
        "filename": detail["filename"],
        "sha256": detail["sha256"],
        "file_type": detail["file_type"],
        "analysis_mode": detail["analysis_mode"],
        "model_version": detail["model_version"],
        "verdict": detail["verdict"],
        "risk_level": detail["risk_level"],
        "risk_score": detail["risk_score"],
        "confidence": detail["confidence"],
        "uncertainty_score": detail["uncertainty_score"],
        "threat_family": detail["threat_family"],
        "top_features": detail["feature_contributions"][:5],
        "evidence": detail["evidence"][:5],
        "mitre_techniques": detail["mitre_techniques"][:6],
        "limitations": detail["limitations"][:4],
    }


def _evidence_based_local_answer(message: str, ctx: Optional[Dict[str, Any]]) -> str:
    """Synthesize a deterministic answer grounded in stored scan evidence + local KB."""
    kb = _kb_lookup(message)
    if ctx is None:
        return kb or (
            "I can assist with PE static metadata, classification explanations, SHAP feature contributions, "
            "continual learning, GAN replay metrics, MITRE ATT&CK indicators, and specific scan investigations. "
            "Select a scan ID to ground responses in stored evidence."
        )

    top_f = ", ".join(
        f"{f['label']}={f['value']} ({f['direction']})" for f in ctx.get("top_features", [])[:3]
    ) or "none recorded"
    mitre = ", ".join(f"{m['id']} ({m['name']})" for m in ctx.get("mitre_techniques", [])[:3]) or "none mapped"
    observed = (
        f"Observed Facts (Scan #{ctx['scan_id']} — {ctx['filename']}): "
        f"Mode={ctx['analysis_mode']} ({ctx['model_version']}), Verdict='{ctx['verdict']}', "
        f"Risk={ctx['risk_score']}/100 ({ctx['risk_level']}), Confidence={ctx['confidence']}%, "
        f"Family={ctx['threat_family']}. Top features: {top_f}. MITRE: {mitre}."
    )
    hypothesis = (
        f"Analytical Note (Hypothesis — not verified runtime proof): "
        f"{kb if kb else 'Corroborate static findings with external threat intelligence or an isolated sandbox before taking remediation action.'}"
    )
    return f"{observed}\n\n{hypothesis}"


async def handle_chat_message(
    db: Session,
    message: str,
    user_id: Optional[int] = None,
    conversation_id: Optional[str] = None,
    scan_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Process an assistant message with optional scan context, persistence, and safe provider routing."""
    settings = get_settings()

    if conversation_id:
        conv = db.query(ChatConversation).filter(ChatConversation.id == conversation_id).first()
    else:
        conv = None

    if conv is None:
        conv = ChatConversation(
            user_id=user_id,
            scan_id=scan_id,
            title=message[:60] if message else "Security Investigation",
        )
        db.add(conv)
        db.flush()

    effective_scan_id = scan_id or conv.scan_id
    scan_ctx: Optional[Dict[str, Any]] = None
    if effective_scan_id:
        scan_row = db.query(Scan).filter(Scan.id == effective_scan_id).first()
        if scan_row:
            scan_ctx = _summarize_scan_context(format_scan_detail(db, scan_row))

    user_msg = ChatMessage(conversation_id=conv.id, role="user", content=message)
    db.add(user_msg)

    provider_used = "local_kb"
    response_text: Optional[str] = None

    # Only call external LLM providers if explicitly enabled AND key is configured on backend
    if settings.ai_provider_allow_external and (settings.openai_api_key or settings.anthropic_api_key):
        sys_prompt = (
            "You are the SENTINEL-CL AI Malware Security Assistant. "
            "Strictly distinguish between Observed Facts from the provided scan evidence and Analytical Hypotheses. "
            "Never claim an unverified hypothesis is a confirmed finding. Be concise and technical."
        )
        context_block = f"\n\nStored Scan Evidence:\n{json.dumps(scan_ctx)}" if scan_ctx else ""

        if settings.openai_api_key:
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.post(
                        "https://api.openai.com/v1/chat/completions",
                        headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                        json={
                            "model": settings.openai_model,
                            "messages": [
                                {"role": "system", "content": sys_prompt + context_block},
                                {"role": "user", "content": message},
                            ],
                            "max_tokens": 350,
                        },
                    )
                    resp.raise_for_status()
                    text = resp.json()["choices"][0]["message"]["content"].strip()
                    if text:
                        response_text = text
                        provider_used = f"openai:{settings.openai_model}"
            except Exception as exc:
                logger.warning("OpenAI chat request failed", extra={"extra_fields": {"err": type(exc).__name__}})

        if response_text is None and settings.anthropic_api_key:
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.post(
                        "https://api.anthropic.com/v1/messages",
                        headers={
                            "x-api-key": settings.anthropic_api_key,
                            "anthropic-version": "2023-06-01",
                            "Content-Type": "application/json",
                        },
                        json={
                            "model": settings.anthropic_model,
                            "max_tokens": 350,
                            "system": sys_prompt + context_block,
                            "messages": [{"role": "user", "content": message}],
                        },
                    )
                    resp.raise_for_status()
                    text = resp.json().get("content", [{}])[0].get("text", "").strip()
                    if text:
                        response_text = text
                        provider_used = f"anthropic:{settings.anthropic_model}"
            except Exception as exc:
                logger.warning("Anthropic chat request failed", extra={"extra_fields": {"err": type(exc).__name__}})

    if response_text is None:
        response_text = _evidence_based_local_answer(message, scan_ctx)
        provider_used = "local_evidence_kb" if scan_ctx else "local_kb"

    evidence_refs = {"scan_id": scan_ctx["scan_id"], "sha256": scan_ctx["sha256"]} if scan_ctx else None
    bot_msg = ChatMessage(
        conversation_id=conv.id,
        role="assistant",
        content=response_text,
        provider=provider_used,
        evidence_refs_json=json.dumps(evidence_refs) if evidence_refs else None,
    )
    db.add(bot_msg)
    db.add(ChatLog(message=message, response=response_text))
    db.commit()

    return {
        "conversation_id": conv.id,
        "scan_id": effective_scan_id,
        "response": response_text,
        "provider": provider_used,
        "evidence_refs": evidence_refs,
    }
