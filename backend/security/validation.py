"""Input sanitization, path-traversal prevention, and upload validation."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Set

from ..core.exceptions import SentinelError

SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

ALLOWED_PE_EXTENSIONS: Set[str] = {
    ".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv", ".cpl", ".efi", ".bin",
}
ALLOWED_SCRIPT_OR_DOC_EXTENSIONS: Set[str] = {
    ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".sh", ".pdf", ".zip", ".elf", ".so",
}
SUPPORTED_EXTENSIONS: Set[str] = ALLOWED_PE_EXTENSIONS | ALLOWED_SCRIPT_OR_DOC_EXTENSIONS

ALLOWED_UPLOAD_MIMES: Set[str] = {
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
    "application/x-executable",
    "application/x-sharedlib",
    "application/pdf",
    "application/zip",
    "text/plain",
    "text/x-python",
    "application/javascript",
    "text/javascript",
    "",  # Some HTTP clients omit MIME type
}


def sanitize_filename(raw_name: str | None) -> str:
    """Strip directory components and dangerous characters from a client filename."""
    if not raw_name:
        return "unnamed.bin"
    base = os.path.basename(raw_name.replace("\\", "/")).strip()
    if not base or base in {".", ".."}:
        return "unnamed.bin"
    cleaned = SAFE_FILENAME_RE.sub("_", base).lstrip(".")
    if not cleaned:
        return "unnamed.bin"
    return cleaned[:180]


def safe_storage_path(base_dir: Path, relative_name: str) -> Path:
    """Resolve a storage path and guarantee it cannot escape *base_dir*."""
    if ".." in Path(relative_name).parts or Path(relative_name).is_absolute():
        raise SentinelError("Invalid storage path.", status_code=400, code="invalid_path")
    base_resolved = base_dir.resolve()
    target = (base_resolved / relative_name).resolve()
    if not target.is_relative_to(base_resolved):
        raise SentinelError("Path traversal detected.", status_code=400, code="path_traversal")
    return target


def validate_upload_metadata(
    filename: str | None,
    content_type: str | None,
    byte_length: int,
    max_bytes: int,
) -> str:
    """Validate upload filename extension, declared MIME type, and size bounds."""
    if byte_length <= 0:
        raise SentinelError("Uploaded file is empty.", status_code=400, code="empty_file")
    if byte_length > max_bytes:
        raise SentinelError(
            f"Uploaded file exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).",
            status_code=413,
            code="file_too_large",
        )

    clean_name = sanitize_filename(filename)
    ext = Path(clean_name).suffix.lower()
    if ext and ext not in SUPPORTED_EXTENSIONS:
        raise SentinelError(
            f"Unsupported file extension '{ext}'. Supported: PE binaries and common static artifacts.",
            status_code=415,
            code="unsupported_extension",
        )

    mime = (content_type or "").split(";")[0].strip().lower()
    if mime not in ALLOWED_UPLOAD_MIMES:
        raise SentinelError(
            f"Unsupported MIME type '{mime}'.",
            status_code=415,
            code="unsupported_mime_type",
        )

    return clean_name
