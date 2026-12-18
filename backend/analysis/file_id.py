"""Magic-byte file identification independent of client-supplied filenames or MIME types."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class FileIdentification:
    file_type: str
    detected_mime: str
    is_pe: bool
    has_mz_header: bool
    has_pe_signature: bool
    details: str


def identify_bytes(data: bytes, filename: Optional[str] = None) -> FileIdentification:
    """Identify binary or script format from magic bytes."""
    n = len(data)
    if n >= 2 and data[:2] == b"MZ":
        has_pe_sig = False
        if n >= 0x40:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if 0 < e_lfanew <= n - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                has_pe_sig = True
        if has_pe_sig:
            return FileIdentification(
                file_type="pe_executable",
                detected_mime="application/vnd.microsoft.portable-executable",
                is_pe=True,
                has_mz_header=True,
                has_pe_signature=True,
                details="Valid MZ/PE signature detected",
            )
        return FileIdentification(
            file_type="dos_or_malformed_pe",
            detected_mime="application/x-dosexec",
            is_pe=True,
            has_mz_header=True,
            has_pe_signature=False,
            details="MZ header present but valid PE\\0\\0 signature missing or out of bounds",
        )

    if n >= 4 and data[:4] == b"\x7fELF":
        return FileIdentification(
            file_type="elf_binary",
            detected_mime="application/x-elf",
            is_pe=False,
            has_mz_header=False,
            has_pe_signature=False,
            details="ELF magic header detected",
        )

    if n >= 5 and data[:5] == b"%PDF-":
        return FileIdentification(
            file_type="pdf_document",
            detected_mime="application/pdf",
            is_pe=False,
            has_mz_header=False,
            has_pe_signature=False,
            details="PDF document signature detected",
        )

    if n >= 4 and data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return FileIdentification(
            file_type="zip_archive",
            detected_mime="application/zip",
            is_pe=False,
            has_mz_header=False,
            has_pe_signature=False,
            details="ZIP/OOXML archive signature detected",
        )

    # Check whether content is predominantly printable text (script/config)
    sample = data[:4096]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    if sample and (printable / len(sample)) > 0.90:
        ext = (filename or "").lower().rsplit(".", 1)[-1] if filename and "." in filename else ""
        return FileIdentification(
            file_type=f"text_script_{ext}" if ext in {"ps1", "bat", "cmd", "vbs", "js", "py", "sh"} else "text_artifact",
            detected_mime="text/plain",
            is_pe=False,
            has_mz_header=False,
            has_pe_signature=False,
            details="Text/script artifact detected",
        )

    return FileIdentification(
        file_type="unknown_binary",
        detected_mime="application/octet-stream",
        is_pe=False,
        has_mz_header=False,
        has_pe_signature=False,
        details="Unrecognized binary format",
    )
