"""Cryptographic hashing utilities operating strictly on raw file bytes."""

from __future__ import annotations

import hashlib
from typing import Dict


def compute_hashes(data: bytes) -> Dict[str, str]:
    """Compute SHA-256, SHA-1, and MD5 digests from raw file bytes."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def compute_metadata_fingerprint(payload: str) -> str:
    """Compute a deterministic identifier for metadata-only heuristic submissions (NOT a file SHA-256)."""
    return hashlib.sha256(f"metadata-only:{payload}".encode("utf-8")).hexdigest()
