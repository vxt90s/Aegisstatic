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
        f"<div><strong>Detected Families:</strong> <span style='color:#f59e0b;font-weight:700;'>{esc(', '.join(report.yara_info.detected_families))}</span></div>"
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
  h2 {{ font-size:16px; color:#f59e0b; border-bottom:1px solid #1e293b; padding-bottom:6px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #1e293b; vertical-align:top; }}
  th {{ color:#94a3b8; font-weight:600; }}
  code {{ background:#0b1120; padding:2px 6px; border-radius:4px; color:#fde68a; word-break:break-all; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(240px, 1fr)); gap:12px; font-size:13px; }}
  .sev {{ padding:2px 8px; border-radius:4px; font-weight:700; font-size:11px; }}
  .sev-high {{ background:#7f1d1d; color:#fecaca; }}
  .sev-medium {{ background:#78350f; color:#fde68a; }}
  .sev-info {{ background:#78350f; color:#fde68a; }}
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
