#!/usr/bin/env python3
"""Build standalone Windows executables for Aegisstatic v1.0.0 (GUI + CLI) with PyInstaller.

Usage:
    python build_exe.py              # Builds standalone Aegisstatic.exe + aegisstatic-cli.exe (--onefile)
    python build_exe.py --onedir     # Builds folder-based distribution instead of single-file GUI exe
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST_DIR = ROOT / "dist"
ASSETS_DIR = ROOT / "assets"
YARA_DIR = ROOT / "yara_rules"
ICON_PATH = ASSETS_DIR / "aegis.ico"


def _sep() -> str:
    return ";" if os.name == "nt" else ":"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_pyinstaller(onedir: bool) -> list[Path]:
    sep = _sep()
    gui_mode = "--onedir" if onedir else "--onefile"

    common_data = [
        f"--add-data={ASSETS_DIR}{sep}assets",
        f"--add-data={YARA_DIR}{sep}yara_rules",
        "--collect-all=yara_x",
        "--hidden-import=pefile",
        "--hidden-import=aegisstatic",
    ]
    icon_arg = [f"--icon={ICON_PATH}"] if ICON_PATH.exists() else []

    # 1. Build Windowed GUI (Aegisstatic.exe)
    gui_cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        gui_mode,
        "--windowed",
        "--name=Aegisstatic",
        *icon_arg,
        *common_data,
        str(ROOT / "aegis_gui.py"),
    ]
    print(">>> Building Aegisstatic GUI:", " ".join(gui_cmd))
    subprocess.run(gui_cmd, cwd=ROOT, check=True)

    # 2. Build Console CLI (aegisstatic-cli.exe)
    cli_cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name=aegisstatic-cli",
        *icon_arg,
        *common_data,
        str(ROOT / "aegis_cli.py"),
    ]
    print(">>> Building Aegisstatic CLI:", " ".join(cli_cmd))
    subprocess.run(cli_cmd, cwd=ROOT, check=True)

    ext = ".exe" if os.name == "nt" else ""
    artifacts: list[Path] = []

    if onedir:
        out_dir = DIST_DIR / "Aegisstatic"
        cli_src = DIST_DIR / f"aegisstatic-cli{ext}"
        if cli_src.exists():
            shutil.copy2(cli_src, out_dir / cli_src.name)
        ext_yara = out_dir / "yara_rules"
        if ext_yara.exists():
            shutil.rmtree(ext_yara)
        shutil.copytree(YARA_DIR, ext_yara)
        zip_path = DIST_DIR / "Aegisstatic-Portable-win64.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for folder, _, files in os.walk(out_dir):
                for fn in sorted(files):
                    fp = Path(folder) / fn
                    zf.write(fp, Path("Aegisstatic") / fp.relative_to(out_dir))
        artifacts.append(zip_path)
    else:
        gui_exe = DIST_DIR / f"Aegisstatic{ext}"
        cli_exe = DIST_DIR / f"aegisstatic-cli{ext}"
        if gui_exe.exists():
            artifacts.append(gui_exe)
        if cli_exe.exists():
            artifacts.append(cli_exe)

        # Also create a portable ZIP bundling both .exe files + editable yara_rules/ + README.md
        zip_path = DIST_DIR / "Aegisstatic-Portable-win64.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            if gui_exe.exists():
                zf.write(gui_exe, Path("Aegisstatic") / gui_exe.name)
            if cli_exe.exists():
                zf.write(cli_exe, Path("Aegisstatic") / cli_exe.name)
            readme = ROOT / "README.md"
            if readme.exists():
                zf.write(readme, Path("Aegisstatic") / "README.md")
            for folder, _, files in os.walk(YARA_DIR):
                for fn in sorted(files):
                    fp = Path(folder) / fn
                    zf.write(fp, Path("Aegisstatic") / "yara_rules" / fp.relative_to(YARA_DIR))
        artifacts.append(zip_path)

    return artifacts


def write_checksums(target_files: list[Path], out_file: Path) -> None:
    lines = []
    for p in target_files:
        if p.exists() and p.is_file():
            lines.append(f"{_sha256_file(p)}  {p.name}")
    out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f">>> Wrote checksums to {out_file}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Package Aegisstatic v1.0.0 into standalone Windows executables.")
    parser.add_argument("--onedir", action="store_true", help="Build onedir folder bundle instead of standalone --onefile GUI exe")
    args = parser.parse_args()

    artifacts = run_pyinstaller(onedir=args.onedir)
    write_checksums(artifacts, DIST_DIR / "SHA256SUMS.txt")
    print("\nBuild complete! Release artifacts in dist/:")
    for a in artifacts:
        print(f"  - {a.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
