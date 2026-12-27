from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .models import Hashes


def compute_file_hashes(data: bytes, imphash: Optional[str] = None) -> Hashes:
    return Hashes(
        md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        imphash=imphash,
    )


def compute_file_hashes_streaming(
    file_path: Path,
    imphash: Optional[str] = None,
    chunk_size: int = 1024 * 1024,
    progress_cb: Optional[Callable[[float], None]] = None,
) -> Hashes:
    """Stream file in 1 MB chunks to compute MD5, SHA-1, and SHA-256 with minimal RAM."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    total_size = file_path.stat().st_size
    processed = 0
    last_reported = -1.0

    with file_path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            processed += len(chunk)
            if progress_cb and total_size > 0:
                frac = min(1.0, processed / total_size)
                if frac - last_reported >= 0.05 or frac >= 1.0:
                    last_reported = frac
                    progress_cb(frac)

    if progress_cb and total_size == 0:
        progress_cb(1.0)

    return Hashes(
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        imphash=imphash,
    )


def compute_imphash(imports: Dict[str, List[str]]) -> Optional[str]:
    """Compute Mandiant/pefile-compatible Import Hash (imphash)."""
    if not imports:
        return None
    entries: List[str] = []
    for dll_name, funcs in imports.items():
        dll = dll_name.strip().lower()
        for ext in (".dll", ".ocx", ".sys"):
            if dll.endswith(ext):
                dll = dll[: -len(ext)]
                break
        for fn in funcs:
            entries.append(f"{dll}.{fn.strip().lower()}")
    if not entries:
        return None
    return hashlib.md5(",".join(entries).encode("ascii", errors="ignore")).hexdigest()
