"""
chat.py — AI assistant logic for SENTINEL-CL.

Priority:
1. Local knowledge-base (instant, no API call needed)
2. OpenAI-compatible API (if OPENAI_API_KEY is set)
3. Anthropic Claude API (if ANTHROPIC_API_KEY is set)
4. Graceful fallback message
"""

from __future__ import annotations

import os
import httpx

# ── Local security knowledge base ────────────────────────────────────────────
SECURITY_KB: dict[str, str] = {
    "ransomware": (
        "Ransomware is malware that encrypts your files and demands payment. "
        "It typically spreads via phishing emails or exploit kits. "
        "Key indicators: high entropy (7+), mass file I/O operations, shadow copy deletion. "
        "Prevention: regular backups, endpoint protection."
    ),
    "entropy": (
        "Entropy measures randomness in a file (0–8 scale). Normal executables score 4–6. "
        "Values above 7 suggest packing or encryption — common in malware to evade signature detection. "
        "Compressed/packed malware scores 7.5+."
    ),
    "forgetting": (
        "Catastrophic forgetting occurs when a neural network forgets previously learned patterns "
        "while training on new data. In malware detection, a model trained sequentially on new threats "
        "loses 63 % accuracy (78 %→14.9 %). GAN replay solves this by generating synthetic past-class samples."
    ),
    "continual": (
        "Continual (or incremental) learning trains a model on a sequence of tasks without "
        "retraining from scratch. SENTINEL-CL uses GAN-based generative replay so the classifier "
        "can learn new malware families without forgetting old ones."
    ),
    "gan": (
        "A GAN (Generative Adversarial Network) has two parts: a Generator that creates synthetic data, "
        "and a Discriminator that distinguishes real from fake. "
        "In SENTINEL-CL, the GAN generates synthetic malware feature vectors of old classes for replay."
    ),
    "replay": (
        "Replay (or rehearsal) is a continual-learning technique that re-exposes a model to samples "
        "from previous tasks during new-task training. SENTINEL-CL uses GAN-generated synthetic samples "
        "instead of storing raw training data, preserving privacy."
    ),
    "trojan": (
        "Trojans disguise as legitimate software. Indicators: suspicious import tables, "
        "unusual API calls (CreateRemoteThread, VirtualAlloc), network connections to unknown IPs. "
        "Named after the Trojan Horse — they appear harmless to gain access."
    ),
    "api": (
        "API calls reveal what a program does. High-risk APIs include CreateProcess, VirtualAlloc, "
        "WriteProcessMemory (memory injection), RegSetValue (persistence), WSAConnect (network). "
        "Malware uses these to perform malicious actions."
    ),
    "pe": (
        "PE (Portable Executable) is the Windows executable format. Key security-relevant fields include "
        "the import table (shows which DLLs are used), section headers (unusual count/entropy may signal packing), "
        "and the optional header (entry point, subsystem)."
    ),
}


def _kb_lookup(message: str) -> str | None:
    """Return a knowledge-base answer if any known keyword is found, else None."""
    lower = message.lower()
    if "ransomware"                        in lower: return SECURITY_KB["ransomware"]
    if "entropy"                           in lower: return SECURITY_KB["entropy"]
    if "forget"                            in lower: return SECURITY_KB["forgetting"]
    if "continual" or "incremental"        in lower: return SECURITY_KB["continual"]
    if "gan"                               in lower: return SECURITY_KB["gan"]
    if "replay" or "rehearsal"             in lower: return SECURITY_KB["replay"]
    if "trojan"                            in lower: return SECURITY_KB["trojan"]
    if "api call"                          in lower: return SECURITY_KB["api"]
    if "pe " in lower or "portable exe"   in lower: return SECURITY_KB["pe"]
    return None


async def get_ai_response(message: str) -> str:
    """
    Return an AI response for *message*.

    Tries KB → OpenAI → Anthropic → fallback in that order.
    """
    # 1. Local KB
    kb = _kb_lookup(message)
    if kb:
        return kb

    # 2. OpenAI-compatible endpoint
    openai_key = os.getenv("OPENAI_API_KEY")
    if openai_key:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [
                            {
                                "role": "system",
                                "content": (
                                    "You are an AI malware security analyst for SENTINEL-CL, "
                                    "a continual-learning malware classification platform. "
                                    "Answer questions about malware, cybersecurity, entropy, GAN replay, "
                                    "and machine learning. Be concise (2–3 sentences). Use plain text."
                                ),
                            },
                            {"role": "user", "content": message},
                        ],
                        "max_tokens": 300,
                    },
                )
                data = resp.json()
                text = data["choices"][0]["message"]["content"].strip()
                if text:
                    return text
        except Exception:
            pass  # fall through to next option

    # 3. Anthropic Claude
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    if anthropic_key:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": anthropic_key,
                        "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": "claude-haiku-20240307",
                        "max_tokens": 300,
                        "system": (
                            "You are an AI malware security analyst for SENTINEL-CL, "
                            "a continual-learning malware classification platform. "
                            "Answer questions about malware, cybersecurity, entropy, GAN replay, "
                            "and machine learning. Be concise (2–3 sentences). Use plain text."
                        ),
                        "messages": [{"role": "user", "content": message}],
                    },
                )
                data = resp.json()
                text = data.get("content", [{}])[0].get("text", "").strip()
                if text:
                    return text
        except Exception:
            pass

    # 4. Graceful fallback
    return (
        "I can help with questions about malware types, entropy, GAN replay, "
        "continual learning, API calls, and cybersecurity in general. "
        "What would you like to know?"
    )
