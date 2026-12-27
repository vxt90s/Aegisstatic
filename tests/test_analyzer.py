from __future__ import annotations

import os
import random
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from aegisstatic.analyzer import analyze_file
from aegisstatic.models import SignatureInfo
from aegisstatic.report import format_terminal_report, to_json, write_html_report


def build_synthetic_pe(
    sections: List[Tuple[str, int, bytes, Optional[int]]],
    imports: Optional[Dict[str, List[str]]] = None,
    ep_rva: Optional[int] = None,
    overlay: bytes = b"",
    cert_blob: bytes = b"",
    trailing_after_cert: bytes = b"",
    extra_strings: bytes = b"",
    corrupt_last_section_bounds: bool = False,
) -> bytes:
    """Construct a valid binary PE32+ (x64) executable for realistic testing.

    sections: list of (name, characteristics, raw_bytes, optional_virtual_size)
    """
    imports = imports or {}
    file_align = 0x200
    sec_align = 0x1000

    def align(val: int, boundary: int) -> int:
        return ((val + boundary - 1) // boundary) * boundary if val > 0 else 0

    # Prepare import section (.idata) if imports are provided
    all_sections = list(sections)
    idata_rva = 0
    idata_size = 0

    # Compute RVAs for user sections first
    next_rva = 0x1000
    sec_rvas: List[int] = []
    for name, chars, data, vsize_override in all_sections:
        sec_rvas.append(next_rva)
        vsize = vsize_override if vsize_override is not None else max(len(data), 0x200)
        next_rva += align(max(vsize, 1), sec_align)

    if imports:
        idata_rva = next_rva
        # Build Import Directory Table (20 bytes per DLL + 20 zero terminator)
        dlls = list(imports.items())
        dir_table_size = (len(dlls) + 1) * 20
        cursor = dir_table_size
        ilt_offsets = []
        for dll, funcs in dlls:
            ilt_offsets.append(cursor)
            cursor += (len(funcs) + 1) * 8  # PE32+ 8-byte thunks

        name_offsets = []
        func_name_offsets: List[List[int]] = []
        str_blob = bytearray()

        for dll, funcs in dlls:
            name_offsets.append(cursor + len(str_blob))
            str_blob.extend(dll.encode("ascii") + b"\x00")
            fn_offs = []
            for fn in funcs:
                if len(str_blob) % 2:
                    str_blob.append(0)
                fn_offs.append(cursor + len(str_blob))
                str_blob.extend(b"\x00\x00" + fn.encode("ascii") + b"\x00")
            func_name_offsets.append(fn_offs)

        idata = bytearray()
        for idx, (dll, funcs) in enumerate(dlls):
            ilt_rva = idata_rva + ilt_offsets[idx]
            dll_name_rva = idata_rva + name_offsets[idx]
            idata.extend(struct.pack("<IIIII", ilt_rva, 0, 0, dll_name_rva, ilt_rva))
        idata.extend(b"\x00" * 20)

        for idx, (dll, funcs) in enumerate(dlls):
            for fn_off in func_name_offsets[idx]:
                idata.extend(struct.pack("<Q", idata_rva + fn_off))
            idata.extend(struct.pack("<Q", 0))

        idata.extend(str_blob)
        if extra_strings:
            idata.extend(b"\x00" + extra_strings + b"\x00")

        idata_size = len(idata)
        all_sections.append((".idata", 0x40000040, bytes(idata), idata_size))
        sec_rvas.append(idata_rva)
        next_rva += align(max(idata_size, 1), sec_align)
    elif extra_strings:
        all_sections.append((".rdata", 0x40000040, extra_strings, len(extra_strings)))
        sec_rvas.append(next_rva)
        next_rva += align(max(len(extra_strings), 1), sec_align)

    num_sections = len(all_sections)
    e_lfanew = 0x80
    opt_size = 240  # PE32+ standard Optional Header (112 + 16*8)
    headers_size = align(e_lfanew + 4 + 20 + opt_size + num_sections * 40, file_align)

    # Calculate raw offsets
    raw_cursor = headers_size
    sec_raw_entries = []
    for idx, (name, chars, raw_data, vsize_override) in enumerate(all_sections):
        rva = sec_rvas[idx]
        if len(raw_data) == 0:
            raw_off = 0
            raw_sz = 0
            padded = b""
        else:
            raw_off = raw_cursor
            raw_sz = align(len(raw_data), file_align)
            padded = raw_data.ljust(raw_sz, b"\x00")
            raw_cursor += raw_sz
        vsize = vsize_override if vsize_override is not None else len(raw_data)
        sec_raw_entries.append((name, vsize, rva, raw_sz, raw_off, chars, padded))

    cert_offset = 0
    cert_size = 0
    if cert_blob:
        cert_offset = raw_cursor + len(overlay)
        cert_size = len(cert_blob)

    # DOS Header
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    dos[0x40:0x44] = b"Rich"

    # PE Signature + COFF Header
    coff = b"PE\x00\x00" + struct.pack(
        "<HHIIIHH",
        0x8664,       # AMD64
        num_sections,
        0x67000000,   # Timestamp
        0,
        0,
        opt_size,
        0x0022,       # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    entry_point = ep_rva if ep_rva is not None else (sec_rvas[0] if sec_rvas else 0x1000)

    # PE32+ Optional Header
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B)             # Magic PE32+
    struct.pack_into("<I", opt, 16, entry_point)      # AddressOfEntryPoint
    struct.pack_into("<Q", opt, 24, 0x140000000)      # ImageBase
    struct.pack_into("<I", opt, 32, sec_align)        # SectionAlignment
    struct.pack_into("<I", opt, 36, file_align)       # FileAlignment
    struct.pack_into("<I", opt, 56, next_rva)         # SizeOfImage
    struct.pack_into("<I", opt, 60, headers_size)     # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 2)                # Subsystem Windows GUI
    struct.pack_into("<I", opt, 108, 16)              # NumberOfRvaAndSizes

    # Data Directories
    if idata_rva:
        struct.pack_into("<II", opt, 112 + 1 * 8, idata_rva, idata_size)
    if cert_offset and cert_size:
        struct.pack_into("<II", opt, 112 + 4 * 8, cert_offset, cert_size)

    # Section Table
    sec_table = bytearray()
    for idx, (name, vsize, rva, raw_sz, raw_off, chars, _) in enumerate(sec_raw_entries):
        nb = name.encode("ascii")[:8].ljust(8, b"\x00")
        out_raw_off = raw_off
        if corrupt_last_section_bounds and idx == len(sec_raw_entries) - 1:
            out_raw_off = 0x999999  # Deliberately beyond EOF
        sec_table.extend(
            nb + struct.pack("<IIIIIIHHI", vsize, rva, raw_sz, out_raw_off, 0, 0, 0, 0, chars)
        )

    out = bytearray()
    out.extend(dos)
    out.extend(coff)
    out.extend(opt)
    out.extend(sec_table)
    out = out.ljust(headers_size, b"\x00")
    for entry in sec_raw_entries:
        out.extend(entry[6])
    out.extend(overlay)
    out.extend(cert_blob)
    out.extend(trailing_after_cert)
    return bytes(out)


class TestAegisstatic(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_sample(self, name: str, data: bytes) -> Path:
        p = self.root / name
        p.write_bytes(data)
        return p

    def test_1_legitimate_microsoft_installer_scores_clean(self) -> None:
        """Legitimate Microsoft app with many WinAPIs, high-entropy .rsrc CAB, and MS URLs must NOT false-positive."""
        rng = random.Random(42)
        normal_code = (b"\x48\x83\xec\x28\x48\x89\x5c\x24\x20\x90\x90\xc3" * 300)
        compressed_rsrc = b"MSCF" + bytes(rng.getrandbits(8) for _ in range(16384))
        cab_overlay = b"MSCF" + bytes(rng.getrandbits(8) for _ in range(8192))

        ms_strings = b"\x00".join([
            b"http://schemas.microsoft.com/SMI/2005/WindowsSettings",
            b"http://www.w3.org/2001/XMLSchema",
            b"http://crl.microsoft.com/pki/crl/products/MicCodSigPCA.crl",
            b"http://ocsp.digicert.com",
            b"https://go.microsoft.com/fwlink/?LinkId=12345",
        ])

        pe_bytes = build_synthetic_pe(
            sections=[
                (".text", 0x60000020, normal_code, None),       # RX normal entropy
                (".rsrc", 0x40000040, compressed_rsrc, None),   # R high entropy (legit installer CAB)
            ],
            imports={
                "KERNEL32.dll": [
                    "VirtualAlloc", "VirtualProtect", "LoadLibraryW", "GetProcAddress",
                    "IsDebuggerPresent", "CreateProcessW", "CreateFileW", "ReadFile",
                    "WriteFile", "CloseHandle", "GetModuleHandleW", "GetSystemInfo",
                    "Sleep", "ExitProcess", "FindFirstFileW", "FindNextFileW",
                    "GetTempPathW", "HeapAlloc", "HeapFree", "QueryPerformanceCounter",
                ],
                "ADVAPI32.dll": [
                    "RegOpenKeyExW", "RegQueryValueExW", "RegCloseKey",
                    "OpenSCManagerW", "CreateServiceW", "CryptAcquireContextW",
                ],
                "WINHTTP.dll": ["WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest"],
            },
            overlay=cab_overlay,
            cert_blob=b"\x30\x82\x01\x00" + b"\xAA" * 512,
            extra_strings=ms_strings,
        )
        p = self._write_sample("MicrosoftEdgeSetup.exe", pe_bytes)

        ms_sig = SignatureInfo(
            status="VALID",
            signature_type="Authenticode",
            is_os_binary=False,
            is_trusted_vendor=True,
            signer_subject="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            has_embedded_cert_table=True,
        )
        rep = analyze_file(p, signature_override=ms_sig)
        self.assertIsNotNone(rep.risk)
        self.assertLess(rep.risk.score, 15, f"Microsoft app false-positived! Score={rep.risk.score}, reasons={rep.risk.reasons}")
        self.assertEqual(rep.risk.verdict, "TRUSTED / CLEAN")
        self.assertGreaterEqual(rep.filtered_benign_url_count, 4)
        self.assertEqual(len(rep.suspicious_urls), 0)

    def test_2_clean_unsigned_dev_binary_scores_low(self) -> None:
        """Clean unsigned developer utility should NOT be falsely flagged as malware."""
        normal_code = (b"\x55\x48\x89\xe5\x48\x83\xec\x20\x31\xc0\xc9\xc3" * 250)
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={
                "KERNEL32.dll": [
                    "GetStdHandle", "WriteConsoleW", "ExitProcess", "HeapAlloc", "HeapFree",
                    "GetCommandLineW", "GetModuleHandleW", "IsDebuggerPresent", "LoadLibraryW",
                    "GetProcAddress", "VirtualAlloc", "GetCurrentProcessId", "GetCurrentThreadId",
                    "GetSystemTimeAsFileTime", "QueryPerformanceCounter", "InitializeSListHead",
                    "UnhandledExceptionFilter", "SetUnhandledExceptionFilter",
                ],
            },
        )
        p = self._write_sample("hello_tool.exe", pe_bytes)
        rep = analyze_file(p, signature_override=SignatureInfo(status="UNSIGNED"))
        self.assertLess(rep.risk.score, 20, f"Clean dev tool false-positived! Score={rep.risk.score}")
        self.assertEqual(rep.risk.verdict, "CLEAN / LOW RISK")

    def test_3_packed_rwx_staged_loader_scores_malicious(self) -> None:
        """UPX/packed RWX malware with minimal imports and high-entropy executable section."""
        rng = random.Random(1337)
        packed_code = bytes(rng.getrandbits(8) for _ in range(12288))
        pe_bytes = build_synthetic_pe(
            sections=[
                ("UPX0", 0xE0000080, b"", 0x10000),            # RWX, raw_size=0, virtual=64KB
                ("UPX1", 0xE0000040, packed_code, None),       # RWX, entropy ~7.98
            ],
            imports={
                "KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"],
            },
            ep_rva=0x11000,  # Inside UPX1
        )
        p = self._write_sample("packed_loader.exe", pe_bytes)
        rep = analyze_file(p, signature_override=SignatureInfo(status="UNSIGNED"))
        self.assertGreaterEqual(rep.risk.score, 70, f"Packed malware missed! Score={rep.risk.score}")
        self.assertEqual(rep.risk.verdict, "LIKELY MALICIOUS")

    def test_4_process_injection_evasion_c2_scores_malicious(self) -> None:
        """Real malware with Remote Process Injection + AMSI bypass + Defender disable + raw IP C2."""
        normal_code = (b"\x48\x83\xec\x28\x90\xc3" * 400)
        evil_strings = b"\x00".join([
            b"AmsiScanBuffer",
            b"Set-MpPreference -DisableRealtimeMonitoring $true",
            b"http://185.220.101.45:8080/gate.php",
            b"https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOp",
        ])
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={
                "KERNEL32.dll": [
                    "OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                    "CreateRemoteThread", "VirtualProtect", "GetProcAddress", "LoadLibraryA",
                    "Sleep", "ExitProcess", "CloseHandle", "GetModuleHandleA",
                    "CreateFileA", "ReadFile", "WriteFile", "GetTempPathA", "WaitForSingleObject",
                ],
            },
            extra_strings=evil_strings,
        )
        p = self._write_sample("injector_stealer.exe", pe_bytes)
        rep = analyze_file(p, signature_override=SignatureInfo(status="UNSIGNED"))
        self.assertGreaterEqual(rep.risk.score, 75, f"Injector malware missed! Score={rep.risk.score}")
        self.assertEqual(rep.risk.verdict, "LIKELY MALICIOUS")
        cap_ids = {c.id for c in rep.capabilities}
        self.assertIn("CAP_REMOTE_INJECTION", cap_ids)
        self.assertIn("CAP_AMSI_ETW_PATCH", cap_ids)

    def test_5_ransomware_with_shadow_copy_wipe_scores_malicious(self) -> None:
        """Ransomware with UTF-16LE shadow copy deletion + file enumeration + encryption."""
        normal_code = (b"\x48\x89\x5c\x24\x08\xc3" * 300)
        wide_strings = (
            "vssadmin.exe delete shadows /all /quiet\x00"
            "bcdedit /set {default} recoveryenabled no\x00"
        ).encode("utf-16le")

        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={
                "KERNEL32.dll": [
                    "FindFirstFileW", "FindNextFileW", "CreateFileW", "ReadFile", "WriteFile",
                    "MoveFileExW", "DeleteFileW", "CloseHandle", "ExitProcess",
                    "GetLogicalDrives", "CreateProcessW", "Sleep", "HeapAlloc", "HeapFree",
                    "GetModuleHandleW", "GetCommandLineW",
                ],
                "ADVAPI32.dll": ["CryptAcquireContextW", "CryptGenKey", "CryptEncrypt"],
            },
            extra_strings=wide_strings,
        )
        p = self._write_sample("locker.exe", pe_bytes)
        rep = analyze_file(p, signature_override=SignatureInfo(status="UNSIGNED"))
        self.assertGreaterEqual(rep.risk.score, 80, f"Ransomware missed! Score={rep.risk.score}")
        self.assertEqual(rep.risk.verdict, "LIKELY MALICIOUS")

    def test_6_tampered_signed_binary_flagged_high_risk(self) -> None:
        """Tampered signature (HashMismatch) must always trigger High Risk."""
        normal_code = (b"\x90\xc3" * 512)
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={"KERNEL32.dll": ["ExitProcess"]},
            cert_blob=b"\x30\x82\x01\x00" + b"\xBB" * 256,
        )
        p = self._write_sample("tampered_ms_app.exe", pe_bytes)
        rep = analyze_file(p, signature_override=SignatureInfo(status="HASH_MISMATCH", signature_type="Authenticode"))
        self.assertGreaterEqual(rep.risk.score, 55, f"Tampered signature missed! Score={rep.risk.score}")

    def test_7_malformed_pe_parses_permissively_without_crash(self) -> None:
        """Corrupted section raw pointers must be recovered gracefully and flagged."""
        normal_code = (b"\x90\xc3" * 512)
        pe_bytes = build_synthetic_pe(
            sections=[
                (".text", 0x60000020, normal_code, None),
                (".bad", 0x60000020, b"\xCC" * 512, None),
            ],
            corrupt_last_section_bounds=True,
        )
        p = self._write_sample("malformed.exe", pe_bytes)
        rep = analyze_file(p, signature_override=SignatureInfo(status="UNSIGNED"))
        self.assertTrue(rep.pe.is_pe)
        self.assertTrue(rep.pe.malformed_pe)
        self.assertGreater(len(rep.pe.header_anomalies), 0)

        # Also verify HTML & JSON report generation works cleanly
        html_out = self.root / "report.html"
        write_html_report(rep, html_out)
        self.assertTrue(html_out.exists())
        self.assertIn("Aegisstatic", html_out.read_text(encoding="utf-8"))
        self.assertIn("malformed.exe", to_json(rep))
        self.assertIn("AEGISSTATIC", format_terminal_report(rep))


    def test_8_signed_binary_with_trailing_payload_after_cert_flagged(self) -> None:
        """Unverified bytes appended AFTER the Authenticode certificate table must not be silently ignored."""
        normal_code = (b"\x90\xc3" * 512)
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={"KERNEL32.dll": ["ExitProcess"]},
            cert_blob=b"\x30\x82\x01\x00" + b"\xAA" * 256,
            trailing_after_cert=b"\xDE\xAD\xBE\xEF" * 100,
        )
        p = self._write_sample("signed_trailing_payload.exe", pe_bytes)
        from aegisstatic.pe_parser import parse_pe
        pe_info = parse_pe(pe_bytes)
        trailing = len(pe_bytes) - (pe_info.cert_table_offset + pe_info.cert_table_size)
        sig = SignatureInfo(
            status="VALID",
            signature_type="Authenticode",
            is_trusted_vendor=True,
            signer_subject="CN=Microsoft Corporation",
            has_embedded_cert_table=True,
            cert_table_offset=pe_info.cert_table_offset,
            cert_table_size=pe_info.cert_table_size,
            trailing_data_after_cert=trailing,
        )
        rep = analyze_file(p, signature_override=sig)
        self.assertGreaterEqual(rep.risk.score, 35, f"Trailing post-cert payload missed! Score={rep.risk.score}")

    def test_9_signed_upx_commercial_installer_gog_galaxy_scores_clean_packed(self) -> None:
        """Legitimately signed UPX-packed installer (like GOG_Galaxy_2.0.exe) with no malicious chains scores clean (UPX PACKED) and filters DER cert URLs."""
        rng = random.Random(2026)
        packed_code = bytes(rng.getrandbits(8) for _ in range(12288))
        # Realistic ASN.1 DER certificate blob containing non-null-terminated DigiCert OCSP URLs
        der_cert = (
            b"\x30\x82\x01\x20"
            b"http://ocsp.digicert.com0A"
            b"http://ocsp.digicert.com0C"
            b"http://ocsp.digicert.com0"
            + b"\xAA" * 256
        )
        pe_bytes = build_synthetic_pe(
            sections=[
                ("UPX0", 0xE0000080, b"", 0x150000),
                ("UPX1", 0xE0000040, packed_code, None),
            ],
            imports={
                "KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect", "ExitProcess"],
                "URLMON.dll": ["URLDownloadToFileW"],
            },
            ep_rva=0x151000,
            cert_blob=der_cert,
        )
        p = self._write_sample("GOG_Galaxy_2.0.exe", pe_bytes)
        gog_sig = SignatureInfo(
            status="VALID",
            signature_type="Authenticode",
            is_trusted_vendor=False,
            signer_subject="CN=GOG sp. z o.o., O=GOG sp. z o.o., L=WARSZAWA, S=MAZOWIECKIE, C=PL",
            has_embedded_cert_table=True,
        )
        rep = analyze_file(p, signature_override=gog_sig)
        self.assertLess(rep.risk.score, 20, f"Legit signed UPX installer false-positived! Score={rep.risk.score}")
        self.assertEqual(rep.risk.verdict, "TRUSTED / CLEAN (UPX PACKED)")
        self.assertEqual(rep.suspicious_urls, [], f"ASN.1 DER cert URLs leaked into IOCs: {rep.suspicious_urls}")

    def test_10_stolen_cert_signed_malware_still_flagged_high_risk(self) -> None:
        """Malware signed with a stolen/abused third-party cert MUST still be caught if active malware chains + C2 are present."""
        normal_code = (b"\x48\x83\xec\x28\x90\xc3" * 400)
        evil_strings = b"\x00".join([
            b"AmsiScanBuffer",
            b"http://185.220.101.45:8080/gate.php",
            b"https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOp",
        ])
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={
                "KERNEL32.dll": [
                    "OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                    "CreateRemoteThread", "VirtualProtect", "GetProcAddress", "LoadLibraryA",
                    "Sleep", "ExitProcess", "CloseHandle", "GetModuleHandleA",
                    "CreateFileA", "ReadFile", "WriteFile", "GetTempPathA", "WaitForSingleObject",
                ],
            },
            extra_strings=evil_strings,
        )
        p = self._write_sample("stolen_cert_stealer.exe", pe_bytes)
        stolen_sig = SignatureInfo(
            status="VALID",
            signature_type="Authenticode",
            is_trusted_vendor=False,
            signer_subject="CN=Random Compromised Shell Company Ltd",
            has_embedded_cert_table=True,
        )
        rep = analyze_file(p, signature_override=stolen_sig)
        self.assertGreaterEqual(rep.risk.score, 50, f"Stolen-cert malware slipped through! Score={rep.risk.score}")

    def test_11_yara_multifile_discovery(self) -> None:
        """Recursive rule pack discovery finds all built-in .yar packs and nested community rules."""
        from aegisstatic.yara_scanner import discover_rule_files
        packs_dir = Path(__file__).resolve().parent.parent / "yara_rules"
        found = discover_rule_files(packs_dir)
        names = {p.name for p in found}
        self.assertTrue({"packers.yar", "ransomware.yar", "stealers.yar", "evasion.yar"}.issubset(names))

    def test_12_yara_x_mocked_backend_and_fault_isolation(self) -> None:
        """YARA-X engine compiles valid rule packs, isolates broken rules, and extracts family metadata."""
        import sys
        import types
        from unittest.mock import patch
        from aegisstatic.yara_scanner import clear_yara_cache, scan_yara

        clear_yara_cache()
        rule_dir = self.root / "rules_mix"
        rule_dir.mkdir()
        (rule_dir / "good_stealer.yar").write_text('rule Lumma_Test { meta: family = "LummaStealer" severity = "HIGH" }', encoding="utf-8")
        (rule_dir / "broken_community.yar").write_text("SYNTAX_BROKEN_RULE {{{", encoding="utf-8")

        # Build a lightweight fake yara_x module matching VirusTotal's real yara_x Python API
        fake_yx = types.ModuleType("yara_x")

        class FakeRule:
            identifier = "Lumma_Test"
            namespace = "good_stealer"
            tags = ["stealer"]
            metadata = [("family", "LummaStealer"), ("severity", "HIGH"), ("category", "stealer"), ("description", "Test Lumma signature")]
            patterns = [types.SimpleNamespace(identifier="$c2")]

        class FakeCompiler:
            def __init__(self) -> None:
                self.sources: List[str] = []
            def new_namespace(self, ns: str) -> None:
                pass
            def add_source(self, src: str) -> None:
                if "SYNTAX_BROKEN_RULE" in src:
                    raise ValueError("syntax error in broken_community.yar")
                self.sources.append(src)
            def build(self) -> object:
                return {"sources": list(self.sources)}

        class FakeScanner:
            def __init__(self, rules: object) -> None:
                self.rules = rules
            def set_timeout(self, secs: int) -> None:
                pass
            def scan(self, data: bytes) -> object:
                return types.SimpleNamespace(matching_rules=[FakeRule()])

        fake_yx.Compiler = FakeCompiler
        fake_yx.Scanner = FakeScanner

        with patch.dict(sys.modules, {"yara_x": fake_yx}):
            matches, info = scan_yara(b"MZ_test_payload", rules_path=rule_dir)

        clear_yara_cache()
        self.assertEqual(info.engine, "yara-x")
        self.assertEqual(info.rule_files_loaded, 1)
        self.assertEqual(info.rule_files_failed, 1)
        self.assertEqual(len(info.warnings), 1)
        self.assertEqual(info.detected_families, ["LummaStealer"])
        self.assertEqual(matches[0]["rule"], "Lumma_Test")
        self.assertEqual(matches[0]["engine"], "yara-x")

    def test_13_yara_python_fallback_when_yara_x_missing(self) -> None:
        """Falls back cleanly to legacy yara-python when yara-x is not installed."""
        import sys
        import types
        from unittest.mock import patch
        from aegisstatic.yara_scanner import clear_yara_cache, scan_yara

        clear_yara_cache()
        rule_dir = self.root / "rules_legacy"
        rule_dir.mkdir()
        (rule_dir / "pack.yar").write_text("rule Legacy_UPX {}", encoding="utf-8")

        fake_yara = types.ModuleType("yara")

        class FakeLegacyMatch:
            rule = "Legacy_UPX"
            namespace = "pack"
            tags = ["packer"]
            meta = {"family": "UPX", "category": "packer", "severity": "MEDIUM", "description": "UPX test"}
            strings = []

        class FakeCompiled:
            def match(self, data: bytes, timeout: int = 15) -> list:
                return [FakeLegacyMatch()]

        def fake_compile(filepath=None, filepaths=None):
            return FakeCompiled()

        fake_yara.compile = fake_compile

        with patch.dict(sys.modules, {"yara_x": None, "yara": fake_yara}):
            matches, info = scan_yara(b"MZ_upx", rules_path=rule_dir)

        clear_yara_cache()
        self.assertEqual(info.engine, "yara-python")
        self.assertEqual(info.rule_files_loaded, 1)
        self.assertEqual(matches[0]["family"], "UPX")
        self.assertEqual(matches[0]["category"], "packer")

    def test_14_yara_category_aware_scoring(self) -> None:
        """Packer YARA rule does not break signed UPX clean score, while stealer YARA rule catches stolen-cert malware."""
        from aegisstatic.models import PEInfo, SectionInfo
        from aegisstatic.scorer import compute_risk

        pe_stub = PEInfo(
            is_pe=True,
            parser_backend="builtin",
            sections=[SectionInfo("UPX1", 0x1000, 0x5000, 0x400, 0x5000, 0xE0000040, 7.9, 7.9, True, True, True, "RWX", ["Known packer/protector section name (UPX1)"])],
            total_import_count=8,
        )
        valid_sig = SignatureInfo(status="VALID", signature_type="Authenticode", is_trusted_vendor=False, signer_subject="CN=Commercial Dev")

        # 1. Packer YARA match on signed binary -> remains TRUSTED / CLEAN (UPX PACKED)
        packer_match = [{"rule": "Aegisstatic_Packer_UPX", "severity": "MEDIUM", "category": "packer", "family": "UPX", "engine": "yara-x", "meta": {}}]
        risk_clean = compute_risk(pe_stub, valid_sig, [], [], packer_match, [])
        self.assertLess(risk_clean.score, 20)
        self.assertEqual(risk_clean.verdict, "TRUSTED / CLEAN (UPX PACKED)")

        # 2. High-severity Stealer YARA match on signed binary -> bypasses heavy dampening & flags High Risk
        stealer_matches = [
            {"rule": "LummaStealer_C2", "severity": "HIGH", "category": "stealer", "family": "LummaStealer", "engine": "yara-x", "meta": {}},
            {"rule": "Aegisstatic_Stealer_Browser", "severity": "HIGH", "category": "stealer", "family": "Generic.InfoStealer", "engine": "yara-x", "meta": {}},
        ]
        risk_stolen = compute_risk(pe_stub, valid_sig, [], [], stealer_matches, [])
        self.assertGreaterEqual(risk_stolen.score, 40)

    def test_15_streaming_hash_and_progress_callbacks(self) -> None:
        """Streaming hashes match direct hashlib and progress callbacks fire monotonically to 100%."""
        import hashlib
        normal_code = (b"\x90\xc3" * 2048)
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={"KERNEL32.dll": ["ExitProcess", "Sleep"]},
        )
        p = self._write_sample("stream_check.exe", pe_bytes)
        events: List[Tuple[int, str]] = []
        rep = analyze_file(
            p,
            signature_override=SignatureInfo(status="UNSIGNED"),
            progress_cb=lambda pct, msg: events.append((pct, msg)),
        )
        self.assertEqual(rep.hashes.sha256, hashlib.sha256(pe_bytes).hexdigest())
        self.assertEqual(rep.hashes.md5, hashlib.md5(pe_bytes).hexdigest())
        self.assertEqual(rep.hashes.sha1, hashlib.sha1(pe_bytes).hexdigest())
        self.assertGreaterEqual(len(events), 5)
        self.assertEqual(events[-1][0], 100)
        pcts = [e[0] for e in events]
        self.assertEqual(pcts, sorted(pcts))
        self.assertGreaterEqual(rep.scan_duration_secs, 0.0)

    def test_16_large_70mb_installer_scans_fast_and_clean(self) -> None:
        """A 70 MB signed installer with a massive compressed overlay scans in under 3s and scores clean."""
        import time
        rng = random.Random(77)
        normal_code = (b"\x48\x83\xec\x28\x90\xc3" * 300)
        # Create a 68 MB CAB overlay using fast repeated random blocks
        block_1mb = bytes(rng.getrandbits(8) for _ in range(1024 * 1024))
        huge_overlay = b"MSCF" + (block_1mb * 68)
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={"KERNEL32.dll": ["ExitProcess", "CreateFileW", "ReadFile", "WriteFile"]},
            overlay=huge_overlay,
        )
        p = self._write_sample("huge_driver_installer.exe", pe_bytes)
        t0 = time.perf_counter()
        rep = analyze_file(
            p,
            signature_override=SignatureInfo(
                status="VALID",
                signature_type="Authenticode",
                is_trusted_vendor=True,
                signer_subject="CN=Advanced Micro Devices",
            ),
        )
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 3.0, f"Large 70 MB installer scan was too slow: {elapsed:.2f}s")
        self.assertEqual(rep.risk.score, 0)
        self.assertEqual(rep.risk.verdict, "TRUSTED / CLEAN")

    def test_17_pefile_backend_flags_out_of_bounds_section_and_skips_huge_checksum(self) -> None:
        """pefile backend flags out-of-bounds section raw offsets AND skips slow verify_checksum() on >32 MB files."""
        import sys
        import types
        from unittest.mock import patch
        from aegisstatic.pe_parser import parse_pe

        checksum_called = {"count": 0}

        class FakeSec:
            def __init__(self, name: bytes, roff: int, rsize: int, vaddr: int, vsize: int, chars: int) -> None:
                self.Name = name
                self.PointerToRawData = roff
                self.SizeOfRawData = rsize
                self.VirtualAddress = vaddr
                self.Misc_VirtualSize = vsize
                self.Characteristics = chars

        class FakePE:
            def __init__(self, data=None, name=None, fast_load=True) -> None:
                self.FILE_HEADER = types.SimpleNamespace(Machine=0x8664, Characteristics=0x0022, TimeDateStamp=0x67000000)
                dd = [types.SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(16)]
                self.OPTIONAL_HEADER = types.SimpleNamespace(
                    Subsystem=2,
                    AddressOfEntryPoint=0x1000,
                    ImageBase=0x140000000,
                    Magic=0x20B,
                    CheckSum=0x12345678,
                    DATA_DIRECTORY=dd,
                )
                self.sections = [
                    FakeSec(b".text\x00\x00\x00", 0x400, 0x200, 0x1000, 0x200, 0x60000020),
                    FakeSec(b".bad\x00\x00\x00\x00", 0x999999, 0x200, 0x2000, 0x200, 0x60000020),
                ]
            def parse_data_directories(self, directories=None) -> None:
                pass
            def get_warnings(self) -> list:
                return []
            def verify_checksum(self) -> bool:
                checksum_called["count"] += 1
                return True
            def close(self) -> None:
                pass

        fake_pefile = types.ModuleType("pefile")
        fake_pefile.PE = FakePE
        fake_pefile.DIRECTORY_ENTRY = {
            "IMAGE_DIRECTORY_ENTRY_IMPORT": 1,
            "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT": 13,
            "IMAGE_DIRECTORY_ENTRY_EXPORT": 0,
            "IMAGE_DIRECTORY_ENTRY_TLS": 9,
            "IMAGE_DIRECTORY_ENTRY_DEBUG": 6,
            "IMAGE_DIRECTORY_ENTRY_RESOURCE": 2,
            "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR": 14,
        }

        small_buf = b"MZ" + b"\x00" * 2048
        huge_buf = b"MZ" + b"\x00" * (33 * 1024 * 1024)

        with patch.dict(sys.modules, {"pefile": fake_pefile}):
            pe_small = parse_pe(small_buf)
            self.assertEqual(pe_small.parser_backend, "pefile")
            self.assertTrue(pe_small.malformed_pe)
            self.assertEqual(checksum_called["count"], 1)

            pe_huge = parse_pe(huge_buf)
            self.assertEqual(pe_huge.parser_backend, "pefile")
            self.assertIsNone(pe_huge.checksum_valid)
            self.assertEqual(checksum_called["count"], 1)  # Must NOT have been called on >32 MB file

    def test_18_ev_cert_game_launcher_epic_style_scores_clean(self) -> None:
        """EV-signed game launcher (EpicGamesLauncher.exe profile) with overlay injection + key polling scores TRUSTED / CLEAN."""
        normal_code = (b"\x48\x83\xec\x28\x90\xc3" * 400)
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={
                "KERNEL32.dll": [
                    "OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                    "CreateRemoteThread", "QueueUserAPC", "SetThreadContext",
                    "LoadLibraryW", "GetProcAddress", "ExitProcess", "Sleep",
                    "CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetModuleHandleW",
                ],
                "USER32.dll": [
                    "GetAsyncKeyState", "GetKeyState", "GetKeyboardState", "GetForegroundWindow",
                ],
            },
        )
        p = self._write_sample("EpicGamesLauncher.exe", pe_bytes)
        ev_sig = SignatureInfo(
            status="VALID",
            signature_type="Authenticode",
            is_trusted_vendor=False,
            is_ev_cert=True,
            signer_subject=(
                "OID.1.3.6.1.4.1.311.60.2.1.3=US, OID.2.5.4.15=Private Organization, "
                "SERIALNUMBER=3025555, CN=Epic Games Inc., O=Epic Games Inc., L=Cary, S=North Carolina, C=US"
            ),
            has_embedded_cert_table=True,
        )
        rep = analyze_file(p, signature_override=ev_sig)
        self.assertLess(rep.risk.score, 20, f"EV game launcher false-positived! Score={rep.risk.score}, reasons={rep.risk.reasons}")
        self.assertEqual(rep.risk.verdict, "TRUSTED / CLEAN")
        cap_ids = {c.id for c in rep.capabilities}
        self.assertIn("CAP_INFO_INPUT_POLLING", cap_ids)
        self.assertNotIn("CAP_KEYLOGGER", cap_ids)

    def test_19_ev_subject_detection_and_real_hook_keylogger(self) -> None:
        """EV OID helper detects EV subjects, SetWindowsHookEx still flags CAP_KEYLOGGER, and EV+C2+YARA still flags High Risk."""
        from aegisstatic.signatures import is_ev_subject
        from aegisstatic.models import PEInfo
        from aegisstatic.scorer import compute_risk

        self.assertTrue(is_ev_subject("OID.2.5.4.15=Private Organization, CN=Epic Games Inc., C=US"))
        self.assertTrue(is_ev_subject("OID.1.3.6.1.4.1.311.60.2.1.3=US, CN=Example Corp"))
        self.assertFalse(is_ev_subject("CN=Random Shell Company Ltd, O=Random Shell, C=US"))

        # Real hook-based keylogger MUST still trigger CAP_KEYLOGGER (MEDIUM)
        normal_code = (b"\x90\xc3" * 300)
        pe_bytes = build_synthetic_pe(
            sections=[(".text", 0x60000020, normal_code, None)],
            imports={
                "KERNEL32.dll": ["ExitProcess", "Sleep", "CreateFileW", "WriteFile", "CloseHandle", "GetModuleHandleW", "LoadLibraryW", "GetProcAddress", "HeapAlloc", "HeapFree", "GetCurrentProcessId", "GetCurrentThreadId", "GetCommandLineW", "GetSystemTimeAsFileTime", "QueryPerformanceCounter", "InitializeSListHead"],
                "USER32.dll": ["SetWindowsHookExW", "GetAsyncKeyState", "GetForegroundWindow"],
            },
        )
        p = self._write_sample("hook_keylogger.exe", pe_bytes)
        rep = analyze_file(p, signature_override=SignatureInfo(status="UNSIGNED"))
        cap_ids = {c.id for c in rep.capabilities}
        self.assertIn("CAP_KEYLOGGER", cap_ids)

        # Even an EV-signed binary with destructive ransomware commands + YARA-X hit MUST still flag High Risk
        from aegisstatic.models import IndicatorFinding
        ev_sig = SignatureInfo(status="VALID", signature_type="Authenticode", is_ev_cert=True, signer_subject="OID.2.5.4.15=Private Organization, CN=Compromised EV Co")
        risk = compute_risk(
            pe=PEInfo(is_pe=True, parser_backend="builtin"),
            signature=ev_sig,
            capabilities=[],
            indicators=[IndicatorFinding("Shadow Copy Deletion", "HIGH", "vssadmin delete shadows /all", "Ransomware")],
            yara_matches=[{"rule": "Aegisstatic_Ransomware_ShadowCopy_Wipe", "severity": "HIGH", "category": "ransomware", "family": "Generic.Ransomware", "engine": "yara-x", "meta": {}}],
            threat_intel=[],
        )
        self.assertGreaterEqual(risk.score, 40)

if __name__ == "__main__":
    unittest.main()
