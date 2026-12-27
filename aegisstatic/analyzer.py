from __future__ import annotations

import datetime
import mmap
import time
from pathlib import Path
from typing import Callable, List, Optional, Tuple, Union

from .capabilities import detect_capabilities
from .entropy import shannon_entropy
from .hashing import compute_file_hashes_streaming, compute_imphash
from .intel import run_threat_intel
from .iocs import analyze_strings_and_iocs, extract_strings
from .models import AnalysisReport, SignatureInfo
from .pe_parser import parse_pe
from .scorer import compute_risk
from .signatures import verify_signature
from .yara_scanner import scan_yara_bounded

TOOL_VERSION = "1.0.0"

ProgressCallback = Callable[[int, str], None]


def _emit(cb: Optional[ProgressCallback], pct: int, stage: str) -> None:
    if cb is not None:
        try:
            cb(max(0, min(100, int(pct))), stage)
        except Exception:
            pass


def analyze_file(
    file_path: Union[str, Path],
    yara_rules_path: Optional[Union[str, Path]] = None,
    vt_api_key: Optional[str] = None,
    use_malwarebazaar: bool = False,
    signature_override: Optional[SignatureInfo] = None,
    progress_cb: Optional[ProgressCallback] = None,
) -> AnalysisReport:
    """Run full calibrated static malware analysis on a file.

    Uses chunked streaming hashes and memory-mapped I/O so even 650+ MB
    installers analyze in ~1-2 seconds with minimal RAM usage.
    """
    t0 = time.perf_counter()
    path = Path(file_path)
    file_size = path.stat().st_size

    # Stage 1: Chunked streaming cryptographic hashes (0% -> 35%)
    _emit(progress_cb, 3, "Streaming file hashes (MD5 / SHA-1 / SHA-256)...")
    hashes = compute_file_hashes_streaming(
        path,
        progress_cb=lambda frac: _emit(
            progress_cb,
            3 + int(frac * 32),
            f"Streaming file hashes ({int(frac * 100)}%)...",
        ),
    )

    # Open memory-mapped view for zero-copy PE parsing, entropy, IOCs, and bounded YARA
    mm: Optional[mmap.mmap] = None
    fh = None
    try:
        if file_size > 0:
            fh = path.open("rb")
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            view = mm
        else:
            view = b""

        # Stage 2: PE Structure, Sections, Imports, and Entropy (35% -> 55%)
        _emit(progress_cb, 38, "Parsing PE headers, sections, imports & entropy...")
        pe_info = parse_pe(view, file_path=str(path))
        if pe_info.is_pe:
            hashes.imphash = compute_imphash(pe_info.imports)
        file_ent = shannon_entropy(view)

        # Stage 3: Authenticode / Windows Catalog Signature Verification (55% -> 70%)
        _emit(progress_cb, 56, "Verifying Authenticode & Windows catalog signature...")
        sig_info = (
            signature_override
            if signature_override is not None
            else verify_signature(path, view, pe_info)
        )

        # Stage 4: ASCII & UTF-16LE Strings, Capabilities & IOCs (70% -> 82%)
        _emit(progress_cb, 70, "Extracting ASCII/UTF-16LE strings, ATT&CK chains & IOCs...")
        cert_exclude: Optional[Tuple[int, int]] = None
        if pe_info.cert_table_offset > 0 and pe_info.cert_table_size > 0:
            cert_exclude = (
                pe_info.cert_table_offset,
                pe_info.cert_table_offset + pe_info.cert_table_size,
            )

        strings = extract_strings(view, exclude_range=cert_exclude)
        capabilities = detect_capabilities(pe_info, strings) if pe_info.is_pe else []
        indicators, susp_urls, susp_ips, filtered_cnt = analyze_strings_and_iocs(strings)

        # Stage 5: YARA-X / Community Rule Packs (82% -> 92%)
        _emit(progress_cb, 82, "Scanning YARA-X / community signature packs...")
        yara_matches, yara_info = scan_yara_bounded(
            view,
            rules_path=Path(yara_rules_path) if yara_rules_path else None,
        )
    finally:
        if mm is not None:
            try:
                mm.close()
            except Exception:
                pass
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass

    # Stage 6: Optional Hash-Only Threat Intelligence (92% -> 96%)
    if vt_api_key or use_malwarebazaar:
        _emit(progress_cb, 92, "Querying hash-only Threat Intelligence...")
    intel_results = run_threat_intel(
        hashes.sha256,
        vt_api_key=vt_api_key,
        use_malwarebazaar=use_malwarebazaar,
    )

    # Stage 7: Calibrated Risk Scoring (96% -> 100%)
    _emit(progress_cb, 96, "Computing calibrated risk score...")
    risk = compute_risk(
        pe=pe_info,
        signature=sig_info,
        capabilities=capabilities,
        indicators=indicators,
        yara_matches=yara_matches,
        threat_intel=intel_results,
    )
    elapsed = round(time.perf_counter() - t0, 3)
    _emit(progress_cb, 100, f"Done in {elapsed:.2f}s")

    return AnalysisReport(
        tool_version=TOOL_VERSION,
        analyzed_at_utc=datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
        file_path=str(path.resolve()),
        file_name=path.name,
        file_size=file_size,
        file_entropy=file_ent,
        hashes=hashes,
        pe=pe_info,
        signature=sig_info,
        capabilities=capabilities,
        indicators=indicators,
        suspicious_urls=susp_urls,
        suspicious_ips=susp_ips,
        filtered_benign_url_count=filtered_cnt,
        yara_matches=yara_matches,
        yara_info=yara_info,
        threat_intel=intel_results,
        risk=risk,
        scan_duration_secs=elapsed,
    )


def analyze_directory(
    dir_path: Union[str, Path],
    recursive: bool = True,
    extensions: tuple = (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl"),
    **kwargs,
) -> List[AnalysisReport]:
    """Batch analyze PE files inside a directory."""
    root = Path(dir_path)
    iterator = root.rglob("*") if recursive else root.glob("*")
    reports: List[AnalysisReport] = []
    for p in iterator:
        if p.is_file() and p.suffix.lower() in extensions:
            try:
                reports.append(analyze_file(p, **kwargs))
            except Exception:
                continue
    return reports
