#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from aegisstatic.analyzer import analyze_directory, analyze_file
from aegisstatic.report import format_terminal_report, to_json, write_html_report


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="aegis_cli",
        description="Aegisstatic — Calibrated Static PE Malware Analyzer",
    )
    parser.add_argument("target", help="Path to a PE file (.exe/.dll/.sys) or directory to scan")
    parser.add_argument("--json", dest="json_out", help="Write full JSON report to this path")
    parser.add_argument("--html", dest="html_out", help="Write interactive HTML report to this path")
    parser.add_argument("--yara", dest="yara_rules", help="Path to a custom YARA rule file (.yar) or directory of rule packs (defaults to yara_rules/)")
    parser.add_argument(
        "--vt-key",
        default=os.environ.get("VT_API_KEY"),
        help="Optional VirusTotal API key (hash-only lookup; or set VT_API_KEY env var)",
    )
    parser.add_argument(
        "--malwarebazaar",
        action="store_true",
        help="Optional hash-only lookup against abuse.ch MalwareBazaar (no key required)",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="When scanning a directory, do not recurse into subdirectories",
    )
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    if target.is_dir():
        reports = analyze_directory(
            target,
            recursive=not args.no_recursive,
            yara_rules_path=args.yara_rules,
            vt_api_key=args.vt_key,
            use_malwarebazaar=args.malwarebazaar,
        )
        if not reports:
            print("No PE files found in directory.")
            return 0
        print(f"Scanned {len(reports)} PE file(s):\n")
        print(f"{'Score':>5}  {'Verdict':<32} {'SigStatus':<16} {'File'}")
        print("-" * 92)
        for rep in sorted(reports, key=lambda r: r.risk.score if r.risk else 0, reverse=True):
            sc = rep.risk.score if rep.risk else 0
            vd = rep.risk.verdict if rep.risk else "N/A"
            print(f"{sc:>5}  {vd:<32} {rep.signature.status:<16} {rep.file_name}")
        return 0

    report = analyze_file(
        target,
        yara_rules_path=args.yara_rules,
        vt_api_key=args.vt_key,
        use_malwarebazaar=args.malwarebazaar,
    )
    print(format_terminal_report(report))

    if args.json_out:
        Path(args.json_out).write_text(to_json(report), encoding="utf-8")
        print(f"JSON report saved to: {args.json_out}")

    if args.html_out:
        write_html_report(report, args.html_out)
        print(f"HTML report saved to: {args.html_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
