"""Shared pytest fixtures including isolated DB/storage and a real minimal PE binary builder."""

from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.core.config import get_settings
from backend.core.database import Base, engine, reconfigure_engine
from backend.ml.classifier import model_registry
from backend.security.rate_limit import rate_limiter


def build_minimal_pe(extra_strings: bytes = b"http://c2-test.example.com/gate\x00VirtualAlloc\x00") -> bytes:
    """
    Construct a minimal syntactically valid 32-bit PE executable with one .text section
    that pefile parses cleanly without errors.
    """
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)  # e_lfanew = 0x80

    pe_sig = b"PE\x00\x00"
    # IMAGE_FILE_HEADER (20 bytes): Machine=I386, NumberOfSections=1, SizeOfOptionalHeader=224, Characteristics=0x0102
    file_header = struct.pack("<HHIIIHH", 0x014C, 1, 1700000000, 0, 0, 224, 0x0102)

    # IMAGE_OPTIONAL_HEADER32 (224 bytes = 96 fixed + 16*8 data directories)
    opt_header = bytearray(224)
    struct.pack_into("<H", opt_header, 0, 0x010B)       # Magic PE32
    struct.pack_into("<I", opt_header, 16, 0x1000)      # AddressOfEntryPoint
    struct.pack_into("<I", opt_header, 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", opt_header, 32, 0x1000)      # SectionAlignment
    struct.pack_into("<I", opt_header, 36, 0x0200)      # FileAlignment
    struct.pack_into("<H", opt_header, 40, 6)           # MajorOSVersion
    struct.pack_into("<H", opt_header, 48, 6)           # MajorSubsystemVersion
    struct.pack_into("<I", opt_header, 56, 0x3000)      # SizeOfImage
    struct.pack_into("<I", opt_header, 60, 0x0200)      # SizeOfHeaders
    struct.pack_into("<H", opt_header, 68, 3)           # Subsystem = CUI
    struct.pack_into("<I", opt_header, 92, 16)          # NumberOfRvaAndSizes

    # IMAGE_SECTION_HEADER (.text, 40 bytes)
    sec_raw_size = 0x0200
    sec_header = bytearray(40)
    sec_header[0:8] = b".text\x00\x00\x00"
    struct.pack_into("<I", sec_header, 8, sec_raw_size)   # VirtualSize
    struct.pack_into("<I", sec_header, 12, 0x1000)        # VirtualAddress
    struct.pack_into("<I", sec_header, 16, sec_raw_size)  # SizeOfRawData
    struct.pack_into("<I", sec_header, 20, 0x0200)        # PointerToRawData
    struct.pack_into("<I", sec_header, 36, 0x60000020)    # CNT_CODE | MEM_EXECUTE | MEM_READ

    headers = bytes(dos_header) + pe_sig + file_header + bytes(opt_header) + bytes(sec_header)
    headers_padded = headers.ljust(0x0200, b"\x00")

    section_body = (b"\x90\xC3" + extra_strings).ljust(sec_raw_size, b"\x00")
    return headers_padded + section_body


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    """Configure isolated DB, storage, artifacts, and fresh TestClient per test."""
    db_file = tmp_path / "test_sentinel.db"
    storage_dir = tmp_path / "storage"
    artifacts_dir = tmp_path / "artifacts"
    db_url = f"sqlite:///{db_file.as_posix()}"

    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("STORAGE_DIR", str(storage_dir))
    monkeypatch.setenv("ARTIFACTS_DIR", str(artifacts_dir))
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-at-least-32-chars-long")
    monkeypatch.setenv("AUTH_REQUIRED", "true")
    monkeypatch.setenv("RETAIN_UPLOADED_SAMPLES", "false")
    monkeypatch.setenv("SANDBOX_ENABLED", "false")
    monkeypatch.setenv("AI_PROVIDER_ALLOW_EXTERNAL", "false")

    get_settings.cache_clear()
    reconfigure_engine(db_url)
    model_registry.clear()
    rate_limiter.reset()

    from backend.main import create_app

    app = create_app()
    with TestClient(app) as client:
        yield client

    model_registry.clear()
    rate_limiter.reset()
    get_settings.cache_clear()
