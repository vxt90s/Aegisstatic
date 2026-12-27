from __future__ import annotations

import datetime
import struct
from typing import Dict, List, Optional, Tuple

from .entropy import section_entropy_profile, shannon_entropy
from .models import OverlayInfo, PEInfo, SectionInfo

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

MACHINE_NAMES = {
    0x014C: "x86 (PE32)",
    0x8664: "x64 (PE32+)",
    0xAA64: "ARM64 (PE32+)",
    0x01C0: "ARM",
    0x01C4: "ARMv7 Thumb-2",
}

SUBSYSTEM_NAMES = {
    1: "Native / Driver",
    2: "Windows GUI",
    3: "Windows Console (CUI)",
    7: "POSIX CUI",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    14: "Xbox",
    16: "Windows Boot Application",
}

KNOWN_PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", ".upx", "upx!",
    ".aspack", ".adata", ".vmp0", ".vmp1", ".vmp2",
    ".themida", ".winlice", ".enigma1", ".enigma2",
    ".mpress1", ".mpress2", ".petite", ".nsp0", ".nsp1",
    "pecompact", "pec1", "pec2", ".fsg", ".mew", ".y0da",
}

ARCHIVE_MAGICS = [
    (b"MSCF", "Microsoft CAB"),
    (b"PK\x03\x04", "ZIP / MSIX"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "MSI / OLE2"),
    (b"NullsoftInst", "NSIS Installer"),
    (b"Inno Setup", "Inno Setup"),
]


def _format_flags(chars: int) -> str:
    r = "R" if (chars & IMAGE_SCN_MEM_READ) else "-"
    w = "W" if (chars & IMAGE_SCN_MEM_WRITE) else "-"
    x = "X" if (chars & IMAGE_SCN_MEM_EXECUTE) else "-"
    return f"{r}{w}{x}"


def _read_cstring(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace").strip()


def _detect_overlay(
    data: bytes,
    sections: List[SectionInfo],
    cert_offset: int,
    cert_size: int,
) -> OverlayInfo:
    if not sections:
        return OverlayInfo()

    max_sec_end = max((s.raw_offset + s.raw_size for s in sections if s.raw_size > 0), default=0)
    file_len = len(data)
    if max_sec_end <= 0 or max_sec_end >= file_len:
        return OverlayInfo()

    # Do NOT treat the Authenticode Security Directory itself as a suspicious overlay!
    overlay_start = max_sec_end
    overlay_end = file_len
    if cert_offset > 0 and cert_size > 0:
        # Certificate table sits right at end of sections (normal signed binary)
        if cert_offset == max_sec_end:
            if cert_offset + cert_size >= file_len:
                return OverlayInfo(present=False)
            overlay_start = cert_offset + cert_size
        elif cert_offset > max_sec_end and cert_offset + cert_size == file_len:
            # Signed installer with payload between last section and cert table
            overlay_end = cert_offset

    if overlay_end <= overlay_start:
        return OverlayInfo(present=False)

    overlay_len = overlay_end - overlay_start
    if overlay_len < 16:
        return OverlayInfo(present=False)

    head_probe = bytes(data[overlay_start : min(overlay_end, overlay_start + 256)])
    if all(b == 0 for b in head_probe):
        return OverlayInfo(present=False)

    # Sample up to 2MB without copying massive multi-hundred-MB installer overlays
    sample = bytes(data[overlay_start : min(overlay_end, overlay_start + 2 * 1024 * 1024)])
    ent = shannon_entropy(sample)

    # Check if an embedded PE sits inside the overlay
    contains_pe = False
    mz_pos = sample.find(b"MZ")
    if mz_pos != -1 and mz_pos + 0x40 < len(sample):
        e_lfanew = struct.unpack_from("<I", sample, mz_pos + 0x3C)[0]
        if 0 < e_lfanew < 0x1000 and mz_pos + e_lfanew + 4 <= len(sample):
            if sample[mz_pos + e_lfanew : mz_pos + e_lfanew + 4] == b"PE\x00\x00":
                contains_pe = True

    archive_type = None
    header_probe = sample[:4096]
    for magic, name in ARCHIVE_MAGICS:
        if magic in header_probe:
            archive_type = name
            break

    return OverlayInfo(
        present=True,
        offset=overlay_start,
        size=overlay_len,
        entropy=ent,
        contains_pe_header=contains_pe,
        contains_archive_magic=archive_type is not None,
        archive_type=archive_type,
    )


def _evaluate_section_anomalies(sec: SectionInfo) -> List[str]:
    anomalies: List[str] = []
    lname = sec.name.strip().lower()

    if sec.is_executable and sec.is_writable:
        anomalies.append("RWX section (simultaneously writable and executable)")

    if lname in KNOWN_PACKER_SECTIONS:
        anomalies.append(f"Known packer/protector section name ({sec.name})")

    # Only flag high entropy on EXECUTABLE sections (never on .rsrc / installers!)
    if sec.is_executable and sec.raw_size >= 1024:
        if sec.entropy >= 7.2:
            anomalies.append(f"High entropy in executable section ({sec.entropy:.2f})")
        elif sec.max_window_entropy >= 7.5 and sec.entropy >= 6.4:
            anomalies.append(
                f"High windowed entropy spike in executable section (peak {sec.max_window_entropy:.2f})"
            )

    if sec.raw_size == 0 and sec.virtual_size >= 4096 and (sec.is_executable or sec.is_writable):
        if lname not in (".bss", "bss"):
            anomalies.append(
                f"Zero raw size with large virtual size ({sec.virtual_size} bytes) — common unpacker stub"
            )

    return anomalies


def _finalize_pe_checks(pe_info: PEInfo, data: bytes) -> PEInfo:
    # Identify which section contains Entry Point
    ep = pe_info.entry_point_rva
    ep_sec_obj: Optional[SectionInfo] = None
    for sec in pe_info.sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= ep < sec.virtual_address + span:
            pe_info.entry_point_section = sec.name
            ep_sec_obj = sec
            break

    if ep > 0:
        if ep_sec_obj is None and not pe_info.is_dll:
            pe_info.header_anomalies.append("Entry point RVA falls outside all mapped sections")
        elif ep_sec_obj is not None:
            if not ep_sec_obj.is_executable and not pe_info.is_dotnet:
                pe_info.header_anomalies.append(
                    f"Entry point is in non-executable section '{ep_sec_obj.name}'"
                )
            if (
                len(pe_info.sections) >= 2
                and ep_sec_obj == pe_info.sections[-1]
                and (ep_sec_obj.is_writable or ep_sec_obj.entropy >= 7.0 or ep_sec_obj.name.lower() in KNOWN_PACKER_SECTIONS)
            ):
                pe_info.header_anomalies.append(
                    f"Entry point resides in suspicious last section '{ep_sec_obj.name}' (packer stub pattern)"
                )

    # Rich header check (between DOS stub and PE header)
    if b"Rich" in data[: min(len(data), 1024)]:
        pe_info.has_rich_header = True

    # Overlay detection (excluding Authenticode cert table)
    pe_info.overlay = _detect_overlay(
        data, pe_info.sections, pe_info.cert_table_offset, pe_info.cert_table_size
    )

    # Count unique total imports (standard + delay-loaded)
    total = sum(len(v) for v in pe_info.imports.values()) + sum(
        len(v) for v in pe_info.delay_imports.values()
    )
    pe_info.total_import_count = total

    # Compile timestamp formatting
    if pe_info.compile_timestamp:
        try:
            dt = datetime.datetime.fromtimestamp(
                pe_info.compile_timestamp, tz=datetime.timezone.utc
            )
            pe_info.compile_time_utc = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OSError, OverflowError, ValueError):
            pe_info.compile_time_utc = "Invalid/ReproducibleHash"

    return pe_info


def _parse_with_pefile(data, file_path: Optional[str] = None) -> Optional[PEInfo]:
    try:
        import pefile  # type: ignore
    except ImportError:
        return None

    malformed = False
    anomalies: List[str] = []
    try:
        if file_path is not None:
            pe = pefile.PE(name=file_path, fast_load=True)
        else:
            pe = pefile.PE(data=bytes(data), fast_load=True)
    except Exception:
        return None

    # Parse directories individually so one malformed directory never breaks the rest
    dirs_to_parse = [
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
    ]
    for d in dirs_to_parse:
        try:
            pe.parse_data_directories(directories=[d])
        except Exception:
            malformed = True
            anomalies.append(f"Malformed PE data directory index {d} (recovered permissively)")

    if pe.get_warnings():
        # Filter out noisy benign pefile warnings; keep genuine structural corruption
        for w in pe.get_warnings():
            wl = w.lower()
            if any(
                k in wl
                for k in ("corrupt", "invalid", "truncated", "suspicious", "overlap", "beyond", "error parsing", "exceeds")
            ):
                anomalies.append(f"PE parser warning: {w}")
                malformed = True

    declared_sections = getattr(pe.FILE_HEADER, "NumberOfSections", len(pe.sections))
    if len(pe.sections) < declared_sections:
        malformed = True
        anomalies.append(
            f"Declared {declared_sections} sections, but only {len(pe.sections)} parsed cleanly"
        )

    machine = pe.FILE_HEADER.Machine
    chars = pe.FILE_HEADER.Characteristics
    opt = pe.OPTIONAL_HEADER
    subsystem = getattr(opt, "Subsystem", 0)

    is_dotnet = False
    try:
        com_dir = opt.DATA_DIRECTORY[14]
        is_dotnet = com_dir.VirtualAddress != 0 and com_dir.Size != 0
    except Exception:
        pass

    cert_offset = 0
    cert_size = 0
    try:
        sec_dir = opt.DATA_DIRECTORY[4]
        cert_offset = sec_dir.VirtualAddress  # Raw file offset for Security Directory
        cert_size = sec_dir.Size
    except Exception:
        pass

    sections: List[SectionInfo] = []
    data_len = len(data)
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        roff = s.PointerToRawData
        rsize = s.SizeOfRawData
        if rsize > 0 and roff >= data_len:
            malformed = True
            anomalies.append(f"Section '{name or '<unnamed>'}' raw pointer exceeds file size")
            raw_data = b""
        elif rsize > 0:
            if roff + rsize > data_len:
                malformed = True
                anomalies.append(f"Section '{name or '<unnamed>'}' raw data extends past EOF")
            sec_end = min(data_len, roff + rsize)
            sec_span = sec_end - roff
            if sec_span > 2 * 1024 * 1024:
                raw_data = bytes(data[roff : roff + 1024 * 1024]) + bytes(data[sec_end - 1024 * 1024 : sec_end])
            else:
                raw_data = bytes(data[roff:sec_end])
        else:
            raw_data = b""
        ent, max_ent = section_entropy_profile(raw_data)
        sc = s.Characteristics
        sec_info = SectionInfo(
            name=name or "<unnamed>",
            virtual_address=s.VirtualAddress,
            virtual_size=s.Misc_VirtualSize,
            raw_offset=s.PointerToRawData,
            raw_size=s.SizeOfRawData,
            characteristics=sc,
            entropy=ent,
            max_window_entropy=max_ent,
            is_executable=bool(sc & IMAGE_SCN_MEM_EXECUTE),
            is_writable=bool(sc & IMAGE_SCN_MEM_WRITE),
            is_readable=bool(sc & IMAGE_SCN_MEM_READ),
            flags_text=_format_flags(sc),
        )
        sec_info.anomalies = _evaluate_section_anomalies(sec_info)
        sections.append(sec_info)

    imports: Dict[str, List[str]] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", errors="replace") if entry.dll else "unknown.dll"
            funcs: List[str] = []
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("ascii", errors="replace"))
                elif imp.ordinal is not None:
                    funcs.append(f"ord#{imp.ordinal}")
            imports.setdefault(dll, []).extend(funcs)

    delay_imports: Dict[str, List[str]] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            dll = entry.dll.decode("ascii", errors="replace") if entry.dll else "unknown.dll"
            funcs = []
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("ascii", errors="replace"))
                elif imp.ordinal is not None:
                    funcs.append(f"ord#{imp.ordinal}")
            delay_imports.setdefault(dll, []).extend(funcs)

    exports: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exports.append(exp.name.decode("ascii", errors="replace"))

    tls_callbacks: List[int] = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
        try:
            cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
            if cb_va and cb_va > opt.ImageBase:
                cb_rva = cb_va - opt.ImageBase
                ptr_size = 8 if opt.Magic == 0x20B else 4
                fmt = "<Q" if ptr_size == 8 else "<I"
                for i in range(16):
                    raw_ptr = pe.get_data(cb_rva + i * ptr_size, ptr_size)
                    if len(raw_ptr) < ptr_size:
                        break
                    val = struct.unpack(fmt, raw_ptr)[0]
                    if val == 0:
                        break
                    tls_callbacks.append(val)
        except Exception:
            pass

    pdb_path = None
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            if hasattr(dbg, "entry") and dbg.entry and hasattr(dbg.entry, "PdbFileName"):
                raw_pdb = dbg.entry.PdbFileName
                if isinstance(raw_pdb, bytes):
                    pdb_path = raw_pdb.rstrip(b"\x00").decode("utf-8", errors="replace")
                    break

    version_info: Dict[str, str] = {}
    if hasattr(pe, "FileInfo") and pe.FileInfo:
        for fi_list in pe.FileInfo:
            items = fi_list if isinstance(fi_list, list) else [fi_list]
            for fi in items:
                if hasattr(fi, "StringTable"):
                    for st in fi.StringTable:
                        for k, v in st.entries.items():
                            ks = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
                            vs = v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
                            version_info[ks] = vs

    checksum_header = getattr(opt, "CheckSum", 0)
    # pefile.verify_checksum() iterates every 32-bit word in pure Python (~50s on 620 MB installers).
    # Skip on files > 32 MB (Windows Authenticode SHA-256 verification covers full image integrity).
    checksum_valid = (
        pe.verify_checksum()
        if (checksum_header != 0 and data_len <= 32 * 1024 * 1024)
        else None
    )

    info = PEInfo(
        is_pe=True,
        parser_backend="pefile",
        architecture=MACHINE_NAMES.get(machine, f"0x{machine:04X}"),
        subsystem=SUBSYSTEM_NAMES.get(subsystem, f"Unknown ({subsystem})"),
        is_dll=bool(chars & 0x2000),
        is_driver=(subsystem == 1),
        is_dotnet=is_dotnet,
        compile_timestamp=pe.FILE_HEADER.TimeDateStamp,
        entry_point_rva=opt.AddressOfEntryPoint,
        image_base=opt.ImageBase,
        checksum_header=checksum_header,
        checksum_valid=checksum_valid,
        pdb_path=pdb_path,
        tls_callbacks=tls_callbacks,
        sections=sections,
        imports=imports,
        delay_imports=delay_imports,
        exports=exports,
        cert_table_offset=cert_offset,
        cert_table_size=cert_size,
        malformed_pe=malformed,
        header_anomalies=anomalies,
        version_info=version_info,
    )
    if hasattr(pe, 'close'):
        try:
            pe.close()
        except Exception:
            pass
    return _finalize_pe_checks(info, data)


def _rva_to_offset(rva: int, sections: List[SectionInfo]) -> Optional[int]:
    if rva == 0:
        return None
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            delta = rva - sec.virtual_address
            if delta < sec.raw_size:
                return sec.raw_offset + delta
    return None


def _parse_builtin_permissive(data: bytes) -> PEInfo:
    """Pure-Python permissive PE32/PE32+ parser (zero external dependencies)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return PEInfo(is_pe=False, parser_backend="builtin")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return PEInfo(is_pe=False, parser_backend="builtin")

    anomalies: List[str] = []
    malformed = False

    coff_off = e_lfanew + 4
    machine, num_sections, timestamp, _, _, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_off + 2 > len(data):
        return PEInfo(
            is_pe=True,
            parser_backend="builtin",
            malformed_pe=True,
            header_anomalies=["Truncated PE Optional Header"],
        )

    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        malformed = True
        anomalies.append(f"Unusual Optional Header magic: 0x{magic:04X}")

    ep_rva = 0
    image_base = 0
    checksum = 0
    subsystem = 0
    data_dirs: List[Tuple[int, int]] = []

    try:
        ep_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        if is_pe64:
            image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
            checksum = struct.unpack_from("<I", data, opt_off + 64)[0]
            subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
            num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
            dd_off = opt_off + 112
        else:
            image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
            checksum = struct.unpack_from("<I", data, opt_off + 64)[0]
            subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
            num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
            dd_off = opt_off + 96

        num_rva = min(num_rva, 16)
        for i in range(num_rva):
            if dd_off + (i + 1) * 8 <= len(data):
                rva, size = struct.unpack_from("<II", data, dd_off + i * 8)
                data_dirs.append((rva, size))
    except struct.error:
        malformed = True
        anomalies.append("Truncated Optional Header fields (recovered permissively)")

    # Parse Section Table
    sec_table_off = opt_off + opt_size
    sections: List[SectionInfo] = []
    capped_sections = min(num_sections, 96)
    if num_sections > 96:
        malformed = True
        anomalies.append(f"Abnormally high section count ({num_sections})")

    for i in range(capped_sections):
        off = sec_table_off + i * 40
        if off + 40 > len(data):
            malformed = True
            anomalies.append("Truncated section header table")
            break
        raw_name = data[off : off + 8]
        name = raw_name.rstrip(b"\x00").decode("ascii", errors="replace") or "<unnamed>"
        vsize, vaddr, rsize, roff, _, _, _, _, s_chars = struct.unpack_from(
            "<IIIIIIHHI", data, off + 8
        )
        if roff > len(data) and rsize > 0:
            malformed = True
            anomalies.append(f"Section '{name}' raw pointer exceeds file size")
            sec_bytes = b""
        else:
            if rsize > 0:
                sec_end = min(len(data), roff + rsize)
                if roff + rsize > len(data):
                    malformed = True
                    anomalies.append(f"Section '{name}' raw data extends past EOF")
                sec_span = sec_end - roff
                if sec_span > 2 * 1024 * 1024:
                    sec_bytes = bytes(data[roff : roff + 1024 * 1024]) + bytes(data[sec_end - 1024 * 1024 : sec_end])
                else:
                    sec_bytes = bytes(data[roff:sec_end])
            else:
                sec_bytes = b""

        ent, max_ent = section_entropy_profile(sec_bytes)
        sec_obj = SectionInfo(
            name=name,
            virtual_address=vaddr,
            virtual_size=vsize,
            raw_offset=roff,
            raw_size=rsize,
            characteristics=s_chars,
            entropy=ent,
            max_window_entropy=max_ent,
            is_executable=bool(s_chars & IMAGE_SCN_MEM_EXECUTE),
            is_writable=bool(s_chars & IMAGE_SCN_MEM_WRITE),
            is_readable=bool(s_chars & IMAGE_SCN_MEM_READ),
            flags_text=_format_flags(s_chars),
        )
        sec_obj.anomalies = _evaluate_section_anomalies(sec_obj)
        sections.append(sec_obj)

    # Parse Imports (Directory 1)
    imports: Dict[str, List[str]] = {}
    if len(data_dirs) > 1 and data_dirs[1][0] != 0:
        imp_off = _rva_to_offset(data_dirs[1][0], sections)
        if imp_off is not None:
            ptr_size = 8 if is_pe64 else 4
            ptr_fmt = "<Q" if is_pe64 else "<I"
            ord_mask = 1 << 63 if is_pe64 else 1 << 31
            for idx in range(512):  # safety cap against malformed loops
                d_off = imp_off + idx * 20
                if d_off + 20 > len(data):
                    break
                orig_ft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, d_off)
                if orig_ft == 0 and name_rva == 0 and ft == 0:
                    break
                dll_off = _rva_to_offset(name_rva, sections)
                dll_name = _read_cstring(data, dll_off) if dll_off is not None else "unknown.dll"
                thunk_rva = orig_ft if orig_ft != 0 else ft
                thunk_off = _rva_to_offset(thunk_rva, sections)
                funcs: List[str] = []
                if thunk_off is not None:
                    for t_idx in range(4096):
                        t_pos = thunk_off + t_idx * ptr_size
                        if t_pos + ptr_size > len(data):
                            break
                        val = struct.unpack_from(ptr_fmt, data, t_pos)[0]
                        if val == 0:
                            break
                        if val & ord_mask:
                            funcs.append(f"ord#{val & 0xFFFF}")
                        else:
                            fn_off = _rva_to_offset(val & 0x7FFFFFFF, sections)
                            if fn_off is not None and fn_off + 2 < len(data):
                                fn_name = _read_cstring(data, fn_off + 2)
                                if fn_name:
                                    funcs.append(fn_name)
                if dll_name:
                    imports.setdefault(dll_name, []).extend(funcs)

    # Parse Exports (Directory 0)
    exports: List[str] = []
    if len(data_dirs) > 0 and data_dirs[0][0] != 0:
        exp_off = _rva_to_offset(data_dirs[0][0], sections)
        if exp_off is not None and exp_off + 40 <= len(data):
            _, _, _, _, _, _, _, num_names, _, names_rva, _ = struct.unpack_from(
                "<IIHHIIIIIII", data, exp_off
            )
            names_off = _rva_to_offset(names_rva, sections)
            if names_off is not None:
                for i in range(min(num_names, 4096)):
                    pos = names_off + i * 4
                    if pos + 4 > len(data):
                        break
                    nrva = struct.unpack_from("<I", data, pos)[0]
                    noff = _rva_to_offset(nrva, sections)
                    if noff is not None:
                        nm = _read_cstring(data, noff)
                        if nm:
                            exports.append(nm)

    # Parse TLS Callbacks (Directory 9)
    tls_callbacks: List[int] = []
    if len(data_dirs) > 9 and data_dirs[9][0] != 0:
        tls_off = _rva_to_offset(data_dirs[9][0], sections)
        if tls_off is not None:
            ptr_size = 8 if is_pe64 else 4
            ptr_fmt = "<Q" if is_pe64 else "<I"
            cb_field_off = tls_off + (24 if is_pe64 else 12)
            if cb_field_off + ptr_size <= len(data):
                cb_va = struct.unpack_from(ptr_fmt, data, cb_field_off)[0]
                if cb_va > image_base:
                    cb_off = _rva_to_offset(cb_va - image_base, sections)
                    if cb_off is not None:
                        for i in range(16):
                            pos = cb_off + i * ptr_size
                            if pos + ptr_size > len(data):
                                break
                            val = struct.unpack_from(ptr_fmt, data, pos)[0]
                            if val == 0:
                                break
                            tls_callbacks.append(val)

    # Debug PDB Path (Directory 6)
    pdb_path = None
    if len(data_dirs) > 6 and data_dirs[6][0] != 0:
        dbg_off = _rva_to_offset(data_dirs[6][0], sections)
        if dbg_off is not None and dbg_off + 28 <= len(data):
            _, _, _, _, dbg_type, dbg_size, _, dbg_raw = struct.unpack_from(
                "<IIHHIIII", data, dbg_off
            )
            if dbg_type == 2 and dbg_raw + 24 < len(data) and data[dbg_raw : dbg_raw + 4] == b"RSDS":
                pdb_path = _read_cstring(data, dbg_raw + 24, max_len=300)

    # Security Directory (Directory 4 - NOTE: VirtualAddress is a RAW file offset!)
    cert_offset, cert_size = (data_dirs[4] if len(data_dirs) > 4 else (0, 0))
    is_dotnet = len(data_dirs) > 14 and data_dirs[14][0] != 0 and data_dirs[14][1] != 0

    info = PEInfo(
        is_pe=True,
        parser_backend="builtin",
        architecture=MACHINE_NAMES.get(machine, f"0x{machine:04X}"),
        subsystem=SUBSYSTEM_NAMES.get(subsystem, f"Unknown ({subsystem})"),
        is_dll=bool(chars & 0x2000),
        is_driver=(subsystem == 1),
        is_dotnet=is_dotnet,
        compile_timestamp=timestamp,
        entry_point_rva=ep_rva,
        image_base=image_base,
        checksum_header=checksum,
        checksum_valid=None,
        pdb_path=pdb_path,
        tls_callbacks=tls_callbacks,
        sections=sections,
        imports=imports,
        delay_imports={},
        exports=exports,
        cert_table_offset=cert_offset,
        cert_table_size=cert_size,
        malformed_pe=malformed,
        header_anomalies=anomalies,
    )
    return _finalize_pe_checks(info, data)


def parse_pe(data, file_path: Optional[str] = None) -> PEInfo:
    """Parse PE file using pefile if available, else pure-Python permissive parser."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return PEInfo(is_pe=False, parser_backend="none")

    pefile_res = _parse_with_pefile(data, file_path=file_path)
    if pefile_res is not None:
        return pefile_res
    return _parse_builtin_permissive(data)
