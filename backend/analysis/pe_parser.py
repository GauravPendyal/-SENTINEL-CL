"""Genuine PE static analysis and feature extraction using pefile."""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

import pefile

ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

SUSPICIOUS_API_CATEGORIES: Dict[str, set[str]] = {
    "memory_injection": {
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
        "WriteProcessMemory", "ReadProcessMemory", "NtAllocateVirtualMemory",
        "NtWriteVirtualMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "MapViewOfFile",
    },
    "process_execution": {
        "CreateProcessA", "CreateProcessW", "CreateProcessInternalW", "WinExec",
        "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW", "OpenProcess",
        "CreateThread", "ResumeThread", "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
    },
    "persistence_registry": {
        "RegSetValueA", "RegSetValueW", "RegSetValueExA", "RegSetValueExW",
        "RegCreateKeyExA", "RegCreateKeyExW", "RegOpenKeyExA", "RegOpenKeyExW",
        "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
    },
    "network_c2": {
        "WSAStartup", "WSAConnect", "connect", "send", "recv", "socket",
        "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
        "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA", "HttpSendRequestW",
        "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpOpen", "WinHttpConnect",
    },
    "crypto_ransom": {
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW",
        "CryptGenRandom", "CryptDeriveKey", "BCryptEncrypt", "BCryptDecrypt",
        "BCryptGenerateSymmetricKey", "CryptStringToBinaryA",
    },
    "evasion_anti_analysis": {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "GetTickCount", "QueryPerformanceCounter", "Sleep", "VirtualQuery",
        "OutputDebugStringA", "GetSystemTime", "FindWindowA", "FindWindowW",
    },
    "discovery_spyware": {
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
        "GetClipboardData", "BitBlt", "GetDC", "CreateToolhelp32Snapshot",
        "Process32FirstW", "Process32NextW", "GetUserNameW", "GetComputerNameW",
    },
}

_API_TO_CATEGORY: Dict[str, str] = {
    api.lower(): cat
    for cat, apis in SUSPICIOUS_API_CATEGORIES.items()
    for api in apis
}


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_strings(data: bytes, max_strings: int = 2000) -> List[str]:
    """Extract printable ASCII and UTF-16LE strings from raw bytes."""
    results: List[str] = []
    for m in ASCII_STRING_RE.finditer(data):
        results.append(m.group().decode("ascii", errors="ignore"))
        if len(results) >= max_strings:
            return results
    for m in UTF16_STRING_RE.finditer(data):
        results.append(m.group().decode("utf-16le", errors="ignore"))
        if len(results) >= max_strings:
            return results
    return results


def _section_permissions(characteristics: int) -> List[str]:
    perms: List[str] = []
    if characteristics & 0x40000000:
        perms.append("READ")
    if characteristics & 0x80000000:
        perms.append("WRITE")
    if characteristics & 0x20000000:
        perms.append("EXEC")
    return perms


def analyze_pe_bytes(data: bytes, is_pe_candidate: bool) -> Dict[str, Any]:
    """
    Parse raw bytes with pefile when applicable and extract deterministic static features.
    Never invents random features when parsing fails or file is non-PE.
    """
    file_size = len(data)
    overall_entropy = shannon_entropy(data)
    strings = extract_strings(data, max_strings=2500)
    strings_count = len(strings)

    base_result: Dict[str, Any] = {
        "file_size": file_size,
        "entropy": overall_entropy,
        "strings_count": strings_count,
        "strings_sample": strings[:150],
        "is_pe": is_pe_candidate,
        "pe_valid": False,
        "pe_error": None,
        "headers": None,
        "sections": [],
        "sections_count": 0,
        "imports": [],
        "imports_count": 0,
        "api_calls": 0,
        "suspicious_apis": {},
        "suspicious_api_total": 0,
        "exports": [],
        "exports_count": 0,
        "resources": [],
        "resources_count": 0,
        "digital_signature": {"present": False, "size": 0, "status": "Not Present"},
        "max_section_entropy": overall_entropy,
        "rwx_sections_count": 0,
        "packed_section_count": 0,
        "has_tls_callback": False,
        "has_overlay": False,
        "overlay_size": 0,
    }

    if not is_pe_candidate:
        return base_result

    pe = None
    try:
        pe = pefile.PE(data=data, fast_load=False)
        base_result["pe_valid"] = True

        # Headers
        ts_raw = int(pe.FILE_HEADER.TimeDateStamp)
        try:
            ts_iso = datetime.fromtimestamp(ts_raw, tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            ts_iso = None

        machine = int(pe.FILE_HEADER.Machine)
        machine_map = {0x014C: "x86 (I386)", 0x8664: "x64 (AMD64)", 0x01C4: "ARMv7", 0xAA64: "ARM64"}
        subsystem = int(pe.OPTIONAL_HEADER.Subsystem) if hasattr(pe, "OPTIONAL_HEADER") else 0
        subsys_map = {1: "Native", 2: "Windows GUI", 3: "Windows CUI (Console)", 9: "Windows CE", 10: "EFI Application"}

        base_result["headers"] = {
            "machine": machine_map.get(machine, f"0x{machine:04X}"),
            "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
            "is_exe": bool(pe.FILE_HEADER.Characteristics & 0x0002),
            "compile_timestamp": ts_raw,
            "compile_time_utc": ts_iso,
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint) if hasattr(pe, "OPTIONAL_HEADER") else None,
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase) if hasattr(pe, "OPTIONAL_HEADER") else None,
            "subsystem": subsys_map.get(subsystem, f"Subsystem {subsystem}"),
            "number_of_sections": int(pe.FILE_HEADER.NumberOfSections),
            "characteristics": hex(pe.FILE_HEADER.Characteristics),
            "dll_characteristics": hex(pe.OPTIONAL_HEADER.DllCharacteristics) if hasattr(pe, "OPTIONAL_HEADER") else None,
        }

        # Sections
        sections: List[Dict[str, Any]] = []
        max_sec_ent = 0.0
        rwx_count = 0
        packed_count = 0
        for sec in pe.sections:
            sec_name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace") or "<unnamed>"
            sec_data = sec.get_data()
            sec_ent = shannon_entropy(sec_data)
            perms = _section_permissions(sec.Characteristics)
            is_rwx = "WRITE" in perms and "EXEC" in perms
            is_packed = sec_ent >= 7.0
            if is_rwx:
                rwx_count += 1
            if is_packed:
                packed_count += 1
            if sec_ent > max_sec_ent:
                max_sec_ent = sec_ent
            sections.append(
                {
                    "name": sec_name,
                    "virtual_address": hex(sec.VirtualAddress),
                    "virtual_size": int(sec.Misc_VirtualSize),
                    "raw_size": int(sec.SizeOfRawData),
                    "entropy": sec_ent,
                    "permissions": perms,
                    "is_rwx": is_rwx,
                    "is_high_entropy": is_packed,
                }
            )
        base_result["sections"] = sections
        base_result["sections_count"] = len(sections)
        base_result["max_section_entropy"] = round(max_sec_ent, 4)
        base_result["rwx_sections_count"] = rwx_count
        base_result["packed_section_count"] = packed_count

        # Imports & suspicious APIs
        imports: List[Dict[str, Any]] = []
        total_api_calls = 0
        suspicious_by_cat: Dict[str, List[str]] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="replace") if entry.dll else "unknown.dll"
                funcs: List[str] = []
                for imp in entry.imports:
                    total_api_calls += 1
                    fname = imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                    funcs.append(fname)
                    cat = _API_TO_CATEGORY.get(fname.lower())
                    if cat:
                        suspicious_by_cat.setdefault(cat, [])
                        if fname not in suspicious_by_cat[cat]:
                            suspicious_by_cat[cat].append(fname)
                imports.append({"dll": dll_name, "function_count": len(funcs), "functions": funcs[:60]})

        base_result["imports"] = imports
        base_result["imports_count"] = len(imports)
        base_result["api_calls"] = total_api_calls
        base_result["suspicious_apis"] = suspicious_by_cat
        base_result["suspicious_api_total"] = sum(len(v) for v in suspicious_by_cat.values())

        # Exports
        exports: List[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:100]:
                if exp.name:
                    exports.append(exp.name.decode("utf-8", errors="replace"))
                else:
                    exports.append(f"ord_{exp.ordinal}")
        base_result["exports"] = exports
        base_result["exports_count"] = len(exports)

        # Resources
        resources: List[Dict[str, Any]] = []
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries[:30]:
                type_name = (
                    pefile.RESOURCE_TYPE.get(res_type.struct.Id, f"ID_{res_type.struct.Id}")
                    if res_type.name is None
                    else str(res_type.name)
                )
                count = len(res_type.directory.entries) if hasattr(res_type, "directory") else 0
                resources.append({"type": type_name, "entries": count})
        base_result["resources"] = resources
        base_result["resources_count"] = len(resources)

        # Digital signature directory (Authenticode)
        sec_dir_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        if hasattr(pe, "OPTIONAL_HEADER") and len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > sec_dir_idx:
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_dir_idx]
            if sec_dir.VirtualAddress > 0 and sec_dir.Size > 0:
                base_result["digital_signature"] = {
                    "present": True,
                    "offset": hex(sec_dir.VirtualAddress),
                    "size": int(sec_dir.Size),
                    "status": "Authenticode directory present (signature not cryptographically verified on host)",
                }

        # TLS callbacks
        base_result["has_tls_callback"] = hasattr(pe, "DIRECTORY_ENTRY_TLS")

        # Overlay
        overlay_offset = pe.get_overlay_data_start_offset()
        if overlay_offset is not None and overlay_offset < file_size:
            base_result["has_overlay"] = True
            base_result["overlay_size"] = file_size - overlay_offset

    except pefile.PEFormatError as exc:
        base_result["pe_valid"] = False
        base_result["pe_error"] = f"Malformed PE structure: {exc}"
    except Exception as exc:
        base_result["pe_valid"] = False
        base_result["pe_error"] = f"PE inspection failed: {type(exc).__name__}"
    finally:
        if pe is not None:
            pe.close()

    return base_result
