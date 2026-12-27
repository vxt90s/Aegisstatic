from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import YaraScanInfo

# In-memory compiled rule cache so directory scans compile rule packs only once.
# Keyed by (engine_name, fingerprint_of_files_and_mtimes)
_COMPILED_CACHE: Dict[Tuple[str, str], Tuple[Any, int, int, List[str]]] = {}


def clear_yara_cache() -> None:
    """Clear compiled YARA rule cache (useful in tests or after editing rules)."""
    _COMPILED_CACHE.clear()


def detect_yara_backend() -> str:
    """Detect available YARA engine, preferring VirusTotal's Rust YARA-X over legacy yara-python."""
    try:
        import yara_x  # type: ignore  # noqa: F401
        return "yara-x"
    except ImportError:
        pass
    try:
        import yara  # type: ignore  # noqa: F401
        return "yara-python"
    except ImportError:
        pass
    return "none"


def get_default_rules_dirs() -> List[Path]:
    """Return default yara_rules directories, supporting both source runs and PyInstaller .exe builds.

    When running as a standalone PyInstaller .exe, checks an external `yara_rules/`
    folder next to Aegisstatic.exe FIRST (so users can drop community packs without
    rebuilding the executable), and also includes bundled `_MEIPASS/yara_rules/`.
    """
    import sys

    dirs: List[Path] = []
    if getattr(sys, "frozen", False):
        exe_rules = Path(sys.executable).resolve().parent / "yara_rules"
        if exe_rules.exists():
            dirs.append(exe_rules)
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            bundled = Path(meipass) / "yara_rules"
            if bundled.exists() and bundled.resolve() not in [d.resolve() for d in dirs]:
                dirs.append(bundled)
    else:
        src_rules = Path(__file__).resolve().parent.parent / "yara_rules"
        if src_rules.exists():
            dirs.append(src_rules)
    return dirs


def discover_rule_files(rules_path: Optional[Path] = None) -> List[Path]:
    """Discover one or more .yar/.yara files recursively from a file or directory."""
    if rules_path is not None:
        if not rules_path.exists():
            return []
        if rules_path.is_file():
            return [rules_path] if rules_path.suffix.lower() in (".yar", ".yara") else []
        return [
            p
            for p in sorted(rules_path.rglob("*"))
            if p.is_file() and p.suffix.lower() in (".yar", ".yara")
        ]

    # Auto-discover across external + bundled directories (deduplicating by relative path)
    seen_rel: set = set()
    files: List[Path] = []
    for base in get_default_rules_dirs():
        for p in sorted(base.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".yar", ".yara"):
                rel_key = str(p.relative_to(base)).lower()
                if rel_key not in seen_rel:
                    seen_rel.add(rel_key)
                    files.append(p)
    return files


def _fingerprint_files(files: List[Path]) -> str:
    h = hashlib.sha256()
    for f in files:
        try:
            st = f.stat()
            h.update(f"{f.resolve()}|{st.st_mtime_ns}|{st.st_size}\n".encode("utf-8", errors="ignore"))
        except OSError:
            h.update(f"{f}\n".encode("utf-8", errors="ignore"))
    return h.hexdigest()


def _namespace_for_file(file_path: Path, base_dir: Optional[Path]) -> str:
    try:
        rel = file_path.relative_to(base_dir) if base_dir and base_dir.is_dir() else file_path.name
    except ValueError:
        rel = file_path.name
    return str(rel).replace("\\", "/").replace("/", "__").rsplit(".", 1)[0]


def _compile_yara_x(files: List[Path], base_dir: Optional[Path]) -> Tuple[Any, int, int, List[str]]:
    import yara_x  # type: ignore

    warnings: List[str] = []
    valid_sources: List[Tuple[str, str, Path]] = []
    failed = 0

    # Fault-isolated validation: verify each file so one broken community rule pack
    # never disables the rest of your rule packs.
    for fp in files:
        ns = _namespace_for_file(fp, base_dir)
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            probe = yara_x.Compiler()
            probe.new_namespace(ns)
            probe.add_source(src)
            probe.build()
            valid_sources.append((ns, src, fp))
        except Exception as exc:
            failed += 1
            warnings.append(f"Skipped invalid YARA-X rule file '{fp.name}': {exc}")

    if not valid_sources:
        return None, 0, failed, warnings

    compiler = yara_x.Compiler()
    for ns, src, _ in valid_sources:
        compiler.new_namespace(ns)
        compiler.add_source(src)
    compiled = compiler.build()
    return compiled, len(valid_sources), failed, warnings


def _compile_yara_python(files: List[Path], base_dir: Optional[Path]) -> Tuple[Any, int, int, List[str]]:
    import yara  # type: ignore

    warnings: List[str] = []
    valid_map: Dict[str, str] = {}
    failed = 0

    for fp in files:
        ns = _namespace_for_file(fp, base_dir)
        try:
            # Validate individually for fault isolation
            yara.compile(filepath=str(fp))
            valid_map[ns] = str(fp)
        except Exception as exc:
            failed += 1
            warnings.append(f"Skipped invalid yara-python rule file '{fp.name}': {exc}")

    if not valid_map:
        return None, 0, failed, warnings

    compiled = yara.compile(filepaths=valid_map)
    return compiled, len(valid_map), failed, warnings


def _extract_meta_yara_x(rule_obj: Any) -> Dict[str, Any]:
    raw_meta = getattr(rule_obj, "metadata", None)
    if raw_meta is None:
        return {}
    if isinstance(raw_meta, dict):
        return dict(raw_meta)
    out: Dict[str, Any] = {}
    try:
        for item in raw_meta:
            if isinstance(item, tuple) and len(item) == 2:
                out[str(item[0])] = item[1]
            elif hasattr(item, "identifier") and hasattr(item, "value"):
                out[str(item.identifier)] = item.value
    except Exception:
        pass
    return out


def _extract_patterns_yara_x(rule_obj: Any) -> List[str]:
    names: List[str] = []
    try:
        for pat in getattr(rule_obj, "patterns", []) or []:
            ident = getattr(pat, "identifier", None)
            if ident:
                names.append(str(ident))
    except Exception:
        pass
    return names[:8]


def _extract_patterns_yara_python(match_obj: Any) -> List[str]:
    names: List[str] = []
    try:
        for sm in getattr(match_obj, "strings", []) or []:
            if hasattr(sm, "identifier"):
                names.append(str(sm.identifier))
            elif isinstance(sm, tuple) and len(sm) >= 2:
                names.append(str(sm[1]))
    except Exception:
        pass
    return sorted(set(names))[:8]


def _normalize_match(
    rule: str,
    namespace: str,
    tags: List[str],
    meta: Dict[str, Any],
    patterns: List[str],
    engine: str,
) -> Dict[str, Any]:
    severity = str(meta.get("severity", "HIGH")).upper()
    if severity not in ("HIGH", "MEDIUM", "INFO"):
        severity = "HIGH"
    family = meta.get("family") or meta.get("malware_family") or meta.get("threat_name")
    category = str(meta.get("category", "malware")).lower()
    description = str(meta.get("description", ""))
    return {
        "rule": rule,
        "namespace": namespace,
        "tags": list(tags),
        "meta": dict(meta),
        "severity": severity,
        "category": category,
        "family": str(family) if family else None,
        "description": description,
        "matched_patterns": patterns,
        "engine": engine,
    }


def scan_yara(
    data: bytes,
    rules_path: Optional[Path] = None,
    timeout_secs: int = 15,
) -> Tuple[List[Dict[str, Any]], YaraScanInfo]:
    """Scan binary bytes using YARA-X (Rust) with automatic fallback to legacy yara-python.

    Supports both a single .yar/.yara file or an entire folder hierarchy of
    community rule packs (e.g., yara_rules/packers.yar, yara_rules/community/*.yar).
    """
    engine = detect_yara_backend()
    if engine == "none":
        return [], YaraScanInfo(
            engine="none",
            warnings=["Neither yara-x nor yara-python is installed (pip install yara-x to enable)."],
        )

    files = discover_rule_files(rules_path)
    base_dir = rules_path if rules_path is not None else (get_default_rules_dirs()[0] if get_default_rules_dirs() else Path("yara_rules"))
    if not files:
        return [], YaraScanInfo(
            engine=engine,
            warnings=[f"No .yar/.yara rule files found in '{base_dir}'."],
        )

    fp_key = (engine, _fingerprint_files(files))
    cached = _COMPILED_CACHE.get(fp_key)
    if cached is not None:
        compiled, loaded_cnt, failed_cnt, warnings = cached
    else:
        if engine == "yara-x":
            compiled, loaded_cnt, failed_cnt, warnings = _compile_yara_x(files, base_dir)
        else:
            compiled, loaded_cnt, failed_cnt, warnings = _compile_yara_python(files, base_dir)
        _COMPILED_CACHE[fp_key] = (compiled, loaded_cnt, failed_cnt, list(warnings))

    if compiled is None:
        return [], YaraScanInfo(
            engine=engine,
            rule_files_loaded=0,
            rule_files_failed=failed_cnt,
            warnings=list(warnings),
        )

    matches_out: List[Dict[str, Any]] = []
    families: List[str] = []

    try:
        if engine == "yara-x":
            import yara_x  # type: ignore

            scanner = yara_x.Scanner(compiled)
            if hasattr(scanner, "set_timeout"):
                scanner.set_timeout(timeout_secs)
            results = scanner.scan(data)
            for m in getattr(results, "matching_rules", []) or []:
                meta = _extract_meta_yara_x(m)
                tags = list(getattr(m, "tags", []) or [])
                ns = str(getattr(m, "namespace", "default"))
                rule_name = str(getattr(m, "identifier", "unknown_rule"))
                pats = _extract_patterns_yara_x(m)
                norm = _normalize_match(rule_name, ns, tags, meta, pats, engine)
                matches_out.append(norm)
                if norm["family"] and norm["family"] not in families:
                    families.append(norm["family"])
        else:
            raw_matches = compiled.match(data=data, timeout=timeout_secs)
            for m in raw_matches:
                meta = dict(getattr(m, "meta", {}) or {})
                tags = list(getattr(m, "tags", []) or [])
                ns = str(getattr(m, "namespace", "default"))
                rule_name = str(getattr(m, "rule", "unknown_rule"))
                pats = _extract_patterns_yara_python(m)
                norm = _normalize_match(rule_name, ns, tags, meta, pats, engine)
                matches_out.append(norm)
                if norm["family"] and norm["family"] not in families:
                    families.append(norm["family"])
    except Exception as exc:
        warnings = list(warnings) + [f"YARA scan runtime error ({engine}): {exc}"]

    info = YaraScanInfo(
        engine=engine,
        rule_files_loaded=loaded_cnt,
        rule_files_failed=failed_cnt,
        warnings=list(warnings),
        detected_families=families,
    )
    return matches_out, info


def scan_yara_bounded(
    data,
    rules_path: Optional[Path] = None,
    max_full_scan_bytes: int = 64 * 1024 * 1024,
    head_bytes: int = 32 * 1024 * 1024,
    tail_bytes: int = 4 * 1024 * 1024,
    timeout_secs: int = 15,
) -> Tuple[List[Dict[str, Any]], YaraScanInfo]:
    """Memory-safe YARA-X / yara-python scan for arbitrarily large files.

    Files <= 64 MB are scanned in full. Larger multi-hundred-MB installers are
    scanned across a 32 MB head + 4 MB tail window so scans stay sub-second
    without loading 650+ MB into RAM.
    """
    n = len(data)
    if n <= max_full_scan_bytes:
        buf = data if isinstance(data, bytes) else bytes(data[:n])
        return scan_yara(buf, rules_path=rules_path, timeout_secs=timeout_secs)

    buf = bytes(data[:head_bytes]) + bytes(data[n - tail_bytes :])
    matches, info = scan_yara(buf, rules_path=rules_path, timeout_secs=timeout_secs)
    size_mb = n / (1024 * 1024)
    note = (
        f"Large file ({size_mb:.1f} MB): YARA scanned {head_bytes // (1024 * 1024)} MB head "
        f"+ {tail_bytes // (1024 * 1024)} MB tail for speed & memory safety."
    )
    if note not in info.warnings:
        info.warnings.append(note)
    return matches, info
