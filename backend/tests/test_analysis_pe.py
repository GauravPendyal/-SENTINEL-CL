"""Tests for hashing, magic-byte identification, PE parsing, and IOC extraction."""

from __future__ import annotations

import hashlib

from backend.analysis.file_id import identify_bytes
from backend.analysis.hashing import compute_hashes
from backend.analysis.indicators import extract_indicators_and_mitre
from backend.analysis.pe_parser import analyze_pe_bytes, shannon_entropy
from backend.tests.conftest import build_minimal_pe


def test_real_sha256_hashing():
    payload = b"sentinel-test-binary-bytes"
    hashes = compute_hashes(payload)
    assert hashes["sha256"] == hashlib.sha256(payload).hexdigest()
    assert len(hashes["md5"]) == 32
    assert len(hashes["sha1"]) == 40


def test_magic_byte_identification():
    pe_bytes = build_minimal_pe()
    ident = identify_bytes(pe_bytes, "renamed.txt")  # ignores client extension
    assert ident.is_pe is True
    assert ident.has_pe_signature is True
    assert ident.file_type == "pe_executable"

    malformed = b"MZ" + b"\x00" * 100
    bad_ident = identify_bytes(malformed, "bad.exe")
    assert bad_ident.is_pe is True
    assert bad_ident.has_pe_signature is False

    pdf_ident = identify_bytes(b"%PDF-1.7\n1 0 obj", "report.pdf")
    assert pdf_ident.is_pe is False
    assert pdf_ident.file_type == "pdf_document"


def test_pe_parsing_extracts_real_headers_sections_and_strings():
    pe_bytes = build_minimal_pe(b"http://198.51.100.42/payload.bin\x00HKLM\\Software\\Microsoft\\Run\\Updater\x00")
    meta = analyze_pe_bytes(pe_bytes, is_pe_candidate=True)
    assert meta["pe_valid"] is True
    assert meta["sections_count"] == 1
    assert meta["sections"][0]["name"] == ".text"
    assert "EXEC" in meta["sections"][0]["permissions"]
    assert meta["headers"]["machine"] == "x86 (I386)"
    assert 0.0 <= meta["entropy"] <= 8.0

    iocs = extract_indicators_and_mitre(meta)
    vals = {i["value"] for i in iocs["indicators"]}
    assert "http://198.51.100.42/payload.bin" in vals
    assert "198.51.100.42" in vals


def test_malformed_pe_fails_cleanly_without_random_features():
    bad = b"MZ" + b"\x90" * 200
    meta1 = analyze_pe_bytes(bad, is_pe_candidate=True)
    meta2 = analyze_pe_bytes(bad, is_pe_candidate=True)
    assert meta1["pe_valid"] is False
    assert meta1["pe_error"] is not None
    assert meta1["entropy"] == meta2["entropy"] == shannon_entropy(bad)
    assert meta1["sections_count"] == 0
    assert meta1["imports_count"] == 0
