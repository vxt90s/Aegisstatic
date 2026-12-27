from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Union

from .models import AnalysisReport

LOGO_DATA_URI = "data:image/png;base64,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"


def to_json(report: AnalysisReport, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent)


def format_terminal_report(report: AnalysisReport) -> str:
    r = report.risk
    assert r is not None
    lines = []
    sep = "=" * 76
    lines.append(sep)
    lines.append(f"  AEGISSTATIC STATIC ANALYSIS REPORT  |  v{report.tool_version}")
    lines.append(sep)
    lines.append(f"  File       : {report.file_name} ({report.file_size:,} bytes | {report.scan_duration_secs:.2f}s)")
    lines.append(f"  Path       : {report.file_path}")
    lines.append(f"  Verdict    : {r.verdict}  (Score: {r.score}/100 | Confidence: {r.confidence})")
    if report.yara_info.detected_families:
        lines.append(f"  Families   : {', '.join(report.yara_info.detected_families)}")
    lines.append(f"  SHA-256    : {report.hashes.sha256}")
    lines.append(f"  MD5        : {report.hashes.md5}  |  Imphash: {report.hashes.imphash or 'N/A'}")
    ev_tag = " [EV]" if report.signature.is_ev_cert else ""
    lines.append(f"  Signature  : {report.signature.status} ({report.signature.signature_type}{ev_tag})")
    if report.signature.signer_subject:
        lines.append(f"  Signer     : {report.signature.signer_subject}")
    if report.pe.is_pe:
        lines.append(
            f"  PE Meta    : {report.pe.architecture} | {report.pe.subsystem} | "
            f"Imports: {report.pe.total_import_count} | Parser: {report.pe.parser_backend}"
        )
    lines.append(
        f"  YARA Engine: {report.yara_info.engine} | "
        f"Rule Packs Loaded: {report.yara_info.rule_files_loaded} | "
        f"Matches: {len(report.yara_matches)}"
    )
    lines.append("-" * 76)
    lines.append("  SCORE BREAKDOWN:")
    for reason in r.reasons:
        pts_str = f"+{reason.points:.0f}" if reason.points > 0 else "INFO"
        lines.append(f"    [{reason.severity:<6}] ({pts_str:>4}) {reason.message}")
    if not r.reasons:
        lines.append("    No suspicious structural, behavioral, YARA, or string indicators found.")

    if report.yara_matches:
        lines.append("-" * 76)
        lines.append(f"  YARA SIGNATURE MATCHES ({report.yara_info.engine}):")
        for ym in report.yara_matches:
            fam = f" | Family: {ym['family']}" if ym.get("family") else ""
            lines.append(
                f"    [{ym.get('severity', 'HIGH'):<6}] {ym['rule']} ({ym.get('namespace', 'default')}){fam}"
            )
            if ym.get("description"):
                lines.append(f"             {ym['description']}")

    if report.pe.sections:
        lines.append("-" * 76)
        lines.append("  SECTIONS:")
        lines.append(f"    {'Name':<10} {'Flags':<6} {'RawSize':>10} {'VirtSize':>10} {'Entropy':>8} {'PeakEnt':>8}")
        for s in report.pe.sections:
            mark = " [!]" if s.anomalies else ""
            lines.append(
                f"    {s.name:<10} {s.flags_text:<6} {s.raw_size:>10,} {s.virtual_size:>10,} "
                f"{s.entropy:>8.2f} {s.max_window_entropy:>8.2f}{mark}"
            )

    if report.capabilities:
        lines.append("-" * 76)
        lines.append("  BEHAVIORAL CAPABILITIES (MITRE ATT&CK):")
        for c in report.capabilities:
            lines.append(f"    [{c.severity:<6}] {c.mitre_id} - {c.name}")
            lines.append(f"             APIs: {', '.join(c.matched_apis[:8])}")

    if report.indicators or report.suspicious_urls or report.suspicious_ips:
        lines.append("-" * 76)
        lines.append(
            f"  HIGH-SIGNAL INDICATORS & IOCs (filtered {report.filtered_benign_url_count} benign URLs):"
        )
        for ind in report.indicators:
            lines.append(f"    [{ind.severity:<6}] {ind.category}: {ind.value}")
        for u in report.suspicious_urls[:10]:
            lines.append(f"    [URL   ] {u}")
        for ip in report.suspicious_ips[:10]:
            lines.append(f"    [IP    ] {ip}")

    lines.append(sep)
    return "\n".join(lines)


def write_html_report(report: AnalysisReport, output_path: Union[str, Path]) -> Path:
    r = report.risk
    assert r is not None
    badge_color = (
        "#16a34a" if r.score < 20 else "#d97706" if r.score < 45 else "#ea580c" if r.score < 70 else "#dc2626"
    )
    esc = html.escape

    sec_rows = "".join(
        f"<tr><td>{esc(s.name)}</td><td>{esc(s.flags_text)}</td>"
        f"<td>{s.raw_size:,}</td><td>{s.virtual_size:,}</td>"
        f"<td>{s.entropy:.2f}</td><td>{s.max_window_entropy:.2f}</td>"
        f"<td>{esc('; '.join(s.anomalies) or 'OK')}</td></tr>"
        for s in report.pe.sections
    )
    reason_rows = "".join(
        f"<tr><td><span class='sev sev-{esc(rs.severity.lower())}'>{esc(rs.severity)}</span></td>"
        f"<td>{esc(rs.category)}</td><td>+{rs.points:.0f}</td><td>{esc(rs.message)}</td></tr>"
        for rs in r.reasons
    ) or "<tr><td colspan='4'>No suspicious findings detected.</td></tr>"

    yara_rows = "".join(
        f"<tr><td><span class='sev sev-{esc(str(ym.get('severity', 'HIGH')).lower())}'>{esc(str(ym.get('severity', 'HIGH')))}</span></td>"
        f"<td><code>{esc(str(ym['rule']))}</code></td>"
        f"<td>{esc(str(ym.get('family') or '—'))}</td>"
        f"<td>{esc(str(ym.get('namespace', 'default')))}</td>"
        f"<td>{esc(str(ym.get('description', '')))}</td></tr>"
        for ym in report.yara_matches
    ) or f"<tr><td colspan='5'>No YARA matches (Engine: {esc(report.yara_info.engine)}, Packs loaded: {report.yara_info.rule_files_loaded}).</td></tr>"

    cap_rows = "".join(
        f"<tr><td><span class='sev sev-{esc(c.severity.lower())}'>{esc(c.severity)}</span></td>"
        f"<td>{esc(c.mitre_id)}</td><td>{esc(c.name)}</td>"
        f"<td><code>{esc(', '.join(c.matched_apis[:8]))}</code></td></tr>"
        for c in report.capabilities
    ) or "<tr><td colspan='4'>No behavioral chains matched.</td></tr>"

    ioc_rows = "".join(
        f"<tr><td><span class='sev sev-{esc(i.severity.lower())}'>{esc(i.severity)}</span></td>"
        f"<td>{esc(i.category)}</td><td><code>{esc(i.value)}</code></td><td>{esc(i.description)}</td></tr>"
        for i in report.indicators
    ) or "<tr><td colspan='4'>No high-signal malicious strings detected.</td></tr>"

    fam_html = (
        f"<div><strong>Detected Families:</strong> <span style='color:#38bdf8;font-weight:700;'>{esc(', '.join(report.yara_info.detected_families))}</span></div>"
        if report.yara_info.detected_families
        else ""
    )

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Aegisstatic Report - {esc(report.file_name)}</title>
<link rel="icon" type="image/png" href="{LOGO_DATA_URI}">
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:24px; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  .card {{ background:#111827; border:1px solid #1e293b; border-radius:10px; padding:18px 22px; margin-bottom:18px; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }}
  .badge {{ background:{badge_color}; color:#fff; padding:8px 16px; border-radius:999px; font-weight:700; font-size:15px; }}
  h1, h2 {{ margin:0 0 12px 0; }}
  h2 {{ font-size:16px; color:#38bdf8; border-bottom:1px solid #1e293b; padding-bottom:6px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #1e293b; vertical-align:top; }}
  th {{ color:#94a3b8; font-weight:600; }}
  code {{ background:#0b1120; padding:2px 6px; border-radius:4px; color:#bae6fd; word-break:break-all; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(240px, 1fr)); gap:12px; font-size:13px; }}
  .sev {{ padding:2px 8px; border-radius:4px; font-weight:700; font-size:11px; }}
  .sev-high {{ background:#7f1d1d; color:#fecaca; }}
  .sev-medium {{ background:#78350f; color:#fde68a; }}
  .sev-info {{ background:#0c4a6e; color:#bae6fd; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="header">
      <div style="display:flex;align-items:center;gap:14px;">
        <img src="{LOGO_DATA_URI}" width="42" height="42" alt="Aegisstatic Logo" style="border-radius:8px;">
        <div>
          <h1>{esc(report.file_name)}</h1>
          <div style="color:#94a3b8;font-size:13px;">Analyzed {esc(report.analyzed_at_utc)} &bull; Aegisstatic v{esc(report.tool_version)} &bull; {report.scan_duration_secs:.2f}s &bull; YARA: {esc(report.yara_info.engine)} ({report.yara_info.rule_files_loaded} packs)</div>
        </div>
      </div>
      <div class="badge">{esc(r.verdict)} &mdash; {r.score}/100</div>
    </div>
    <div class="grid" style="margin-top:16px;">
      <div><strong>Size:</strong> {report.file_size:,} bytes<br><strong>File Entropy:</strong> {report.file_entropy:.2f}</div>
      <div><strong>Architecture:</strong> {esc(report.pe.architecture)}<br><strong>Subsystem:</strong> {esc(report.pe.subsystem)}</div>
      <div><strong>Signature:</strong> {esc(report.signature.status)} ({esc(report.signature.signature_type)}{' [EV]' if report.signature.is_ev_cert else ''})<br><strong>Signer:</strong> {esc(report.signature.signer_subject or 'None')}</div>
      <div><strong>SHA-256:</strong><br><code>{esc(report.hashes.sha256)}</code></div>
      {fam_html}
    </div>
  </div>
  <div class="card">
    <h2>Score Explanation (Raw: {r.raw_score} | Dampening: {r.dampening_factor}x)</h2>
    <table><thead><tr><th>Severity</th><th>Category</th><th>Points</th><th>Reason</th></tr></thead><tbody>{reason_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>YARA-X / Community Signature Matches (Engine: {esc(report.yara_info.engine)})</h2>
    <table><thead><tr><th>Severity</th><th>Rule</th><th>Family</th><th>Pack</th><th>Description</th></tr></thead><tbody>{yara_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>PE Sections</h2>
    <table><thead><tr><th>Name</th><th>Flags</th><th>Raw Size</th><th>Virtual Size</th><th>Entropy</th><th>Peak Window</th><th>Status</th></tr></thead><tbody>{sec_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>MITRE ATT&amp;CK Behavioral Capabilities</h2>
    <table><thead><tr><th>Severity</th><th>MITRE</th><th>Capability</th><th>Correlated APIs / Evidence</th></tr></thead><tbody>{cap_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>High-Signal Indicators (Filtered {report.filtered_benign_url_count} benign URLs)</h2>
    <table><thead><tr><th>Severity</th><th>Category</th><th>Matched Value</th><th>Description</th></tr></thead><tbody>{ioc_rows}</tbody></table>
  </div>
</div>
</body>
</html>
"""
    out = Path(output_path)
    out.write_text(doc, encoding="utf-8")
    return out
