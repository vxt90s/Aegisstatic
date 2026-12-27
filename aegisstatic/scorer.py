from __future__ import annotations

from typing import Any, Dict, List

from .signatures import is_ev_subject
from .models import (
    CapabilityFinding,
    IndicatorFinding,
    PEInfo,
    RiskAssessment,
    ScoreReason,
    SignatureInfo,
    ThreatIntelResult,
)

# Active malware behaviors that should NOT be heavily dampened even if signed (catches stolen certs)
ACTIVE_MALWARE_CAP_IDS = {
    "CAP_REMOTE_INJECTION",
    "CAP_PROCESS_HOLLOWING",
    "CAP_AMSI_ETW_PATCH",
    "CAP_LSASS_DUMP",
    "CAP_RANSOMWARE_PATTERN",
    "CAP_KEYLOGGER",
    "CAP_REGISTRY_RUN_PERSISTENCE",
}


def compute_risk(
    pe: PEInfo,
    signature: SignatureInfo,
    capabilities: List[CapabilityFinding],
    indicators: List[IndicatorFinding],
    yara_matches: List[Dict[str, Any]],
    threat_intel: List[ThreatIntelResult],
) -> RiskAssessment:
    """Calibrated, category-capped risk scoring engine.

    Design principles:
    1. Category caps stop multi-feature benign apps from exploding past 100.
    2. Standalone CRT/Win32 APIs and compressed .rsrc sections contribute 0 pts.
    3. Valid OS-verified signatures strongly dampen purely structural/packer
       signals (e.g., legitimate UPX-packed installers like GOG Galaxy), while
       preserving strong detection if active malware chains, C2 indicators,
       YARA hits, signature tampering, or Threat Intel hits are present.
    """
    reasons: List[ScoreReason] = []
    structural_pts = 0.0
    capability_pts = 0.0
    indicator_pts = 0.0
    yara_pts = 0.0
    critical_override_pts = 0.0  # Never dampened by valid signatures

    is_upx_packed = False
    is_packed = False

    # --- 1. Structural & Packing Signals (capped at 45) ---
    if pe.is_pe:
        if pe.malformed_pe:
            structural_pts += 18.0
            reasons.append(
                ScoreReason("structural", 18.0, "MEDIUM", "Malformed PE header/table required permissive parsing.")
            )

        for anom in pe.header_anomalies:
            if "Entry point" in anom:
                structural_pts += 15.0
                reasons.append(ScoreReason("structural", 15.0, "HIGH", anom))

        rwx_count = 0
        high_ent_exec_count = 0
        packer_sec_count = 0
        for sec in pe.sections:
            if sec.name.strip().lower() in ("upx0", "upx1", "upx2", ".upx", "upx!"):
                is_upx_packed = True
                is_packed = True
            for a in sec.anomalies:
                if "RWX section" in a:
                    rwx_count += 1
                    pts = 22.0 if rwx_count == 1 else 8.0
                    structural_pts += pts
                    reasons.append(ScoreReason("structural", pts, "HIGH", f"Section '{sec.name}': {a}"))
                elif "Known packer" in a:
                    is_packed = True
                    packer_sec_count += 1
                    pts = 18.0 if packer_sec_count == 1 else 6.0
                    structural_pts += pts
                    reasons.append(ScoreReason("structural", pts, "HIGH", f"Section '{sec.name}': {a}"))
                elif "High entropy in executable" in a:
                    is_packed = True
                    high_ent_exec_count += 1
                    pts = 18.0 if high_ent_exec_count == 1 else 6.0
                    structural_pts += pts
                    reasons.append(ScoreReason("structural", pts, "HIGH", f"Section '{sec.name}': {a}"))
                elif "High windowed entropy" in a:
                    structural_pts += 10.0
                    reasons.append(ScoreReason("structural", 10.0, "MEDIUM", f"Section '{sec.name}': {a}"))
                elif "Zero raw size" in a:
                    structural_pts += 12.0
                    reasons.append(ScoreReason("structural", 12.0, "MEDIUM", f"Section '{sec.name}': {a}"))

        if pe.total_import_count == 0 and not pe.is_dotnet and not pe.is_dll:
            is_packed = True
            structural_pts += 22.0
            reasons.append(
                ScoreReason("structural", 22.0, "HIGH", "Zero static imports in native executable (packed or shellcode stub).")
            )

        if pe.tls_callbacks:
            structural_pts += 10.0
            reasons.append(
                ScoreReason(
                    "structural",
                    10.0,
                    "MEDIUM",
                    f"{len(pe.tls_callbacks)} TLS callback(s) execute before main entry point.",
                )
            )

        if pe.overlay.present and not pe.overlay.contains_archive_magic:
            if pe.overlay.contains_pe_header and signature.status != "VALID":
                structural_pts += 14.0
                reasons.append(
                    ScoreReason(
                        "structural",
                        14.0,
                        "MEDIUM",
                        f"Unsigned overlay ({pe.overlay.size:,} bytes) contains an embedded PE header (dropper pattern).",
                    )
                )
            elif pe.overlay.entropy >= 7.6 and pe.overlay.size >= 4096 and signature.status != "VALID":
                structural_pts += 10.0
                reasons.append(
                    ScoreReason(
                        "structural",
                        10.0,
                        "MEDIUM",
                        f"Large high-entropy ({pe.overlay.entropy:.2f}) non-archive overlay in unsigned binary.",
                    )
                )

    structural_pts = min(structural_pts, 45.0)

    # --- 2. Behavioral API Chains (capped at 45) ---
    has_active_malicious_behavior = False
    for cap in capabilities:
        if cap.id in ACTIVE_MALWARE_CAP_IDS:
            has_active_malicious_behavior = True
        if cap.severity == "HIGH":
            capability_pts += 28.0
            reasons.append(ScoreReason("capability", 28.0, "HIGH", f"[{cap.mitre_id}] {cap.name}"))
        elif cap.severity == "MEDIUM":
            capability_pts += 14.0
            reasons.append(ScoreReason("capability", 14.0, "MEDIUM", f"[{cap.mitre_id}] {cap.name}"))

    capability_pts = min(capability_pts, 45.0)

    # --- 3. High-Signal Malicious Strings & IOCs (capped at 45) ---
    for ind in indicators:
        if ind.severity == "HIGH":
            has_active_malicious_behavior = True
            if ind.category in (
                "Shadow Copy Deletion",
                "Shadow Copy WMIC/PowerShell Wipe",
                "Boot Recovery Disabled",
                "Windows Defender Tampering",
            ):
                critical_override_pts += 30.0
                reasons.append(ScoreReason("critical_indicator", 30.0, "HIGH", f"{ind.category}: {ind.value}"))
            else:
                indicator_pts += 25.0
                reasons.append(ScoreReason("indicator", 25.0, "HIGH", f"{ind.category}: {ind.value}"))
        elif ind.severity == "MEDIUM":
            has_active_malicious_behavior = True
            indicator_pts += 12.0
            reasons.append(ScoreReason("indicator", 12.0, "MEDIUM", f"{ind.category}: {ind.value}"))

    indicator_pts = min(indicator_pts, 45.0)

    # --- 4. YARA Matches (capped at 55) ---
    for ym in yara_matches:
        meta = ym.get("meta", {}) or {}
        sev = str(ym.get("severity") or meta.get("severity", "HIGH")).upper()
        cat = str(ym.get("category") or meta.get("category", "malware")).lower()
        fam = ym.get("family") or meta.get("family")
        if cat == "packer":
            is_packed = True
            if fam and "upx" in str(fam).lower():
                is_upx_packed = True
            pts = 10.0 if sev != "INFO" else 0.0
        else:
            if sev == "HIGH":
                has_active_malicious_behavior = True
                pts = 32.0
            elif sev == "MEDIUM":
                pts = 15.0
            else:
                pts = 0.0
        if pts > 0:
            yara_pts += pts
            fam_suffix = f" [Family: {fam}]" if fam else ""
            reasons.append(ScoreReason("yara", pts, sev, f"YARA ({ym.get('engine', 'yara')}): {ym['rule']}{fam_suffix}"))
    yara_pts = min(yara_pts, 55.0)

    # --- 5. Signature Integrity & Context-Aware Trust Calibration ---
    dampening = 1.0
    if signature.status == "HASH_MISMATCH":
        critical_override_pts += 55.0
        reasons.append(
            ScoreReason(
                "signature",
                55.0,
                "HIGH",
                "Digital signature HASH MISMATCH — binary was modified/tampered after signing!",
            )
        )
    elif signature.status == "NOT_TRUSTED":
        critical_override_pts += 30.0
        reasons.append(
            ScoreReason(
                "signature",
                30.0,
                "HIGH",
                "Untrusted or self-signed Authenticode certificate.",
            )
        )
    elif signature.status == "VALID":
        if signature.trailing_data_after_cert > 128:
            critical_override_pts += 35.0
            reasons.append(
                ScoreReason(
                    "signature",
                    35.0,
                    "HIGH",
                    f"{signature.trailing_data_after_cert:,} unverified non-zero bytes appended AFTER the certificate table.",
                )
            )

        is_ev = bool(signature.is_ev_cert or is_ev_subject(signature.signer_subject))
        ev_label = " [EV Cert]" if is_ev else ""
        if has_active_malicious_behavior:
            # Active dual-use/malicious chains on a signed binary:
            # - Major trusted vendors & hardware-vetted EV orgs: 0.35x (avoids FPs on
            #   game overlays/launchers like Epic Games while still surfacing YARA/C2/ransomware).
            # - Standard OV certs: 0.60x (preserves strong detection against stolen/abused certs).
            dampening = 0.35 if (signature.is_trusted_vendor or is_ev) else 0.60
            reasons.append(
                ScoreReason(
                    "signature",
                    0.0,
                    "INFO",
                    f"Valid OS-trusted {signature.signature_type}{ev_label} signature ({signature.signer_subject or 'OS Binary'}), "
                    f"with dual-use/active API behaviors — calibrated dampening ({dampening:.2f}x) applied.",
                )
            )
        else:
            # Purely structural/packer findings (e.g., legit UPX-packed signed installer)
            dampening = 0.12 if (signature.is_trusted_vendor or is_ev) else 0.18
            reasons.append(
                ScoreReason(
                    "signature",
                    0.0,
                    "INFO",
                    f"Valid OS-trusted {signature.signature_type}{ev_label} signature ({signature.signer_subject or 'OS Binary'}) "
                    f"with no active malicious behaviors — heuristic FP dampening ({dampening:.2f}x) applied.",
                )
            )

    # --- 6. Optional Threat Intelligence (Authoritative) ---
    for ti in threat_intel:
        if ti.found and ti.malicious_count > 0:
            if ti.provider == "MalwareBazaar":
                critical_override_pts += 85.0
                reasons.append(ScoreReason("threat_intel", 85.0, "HIGH", ti.detail))
            elif ti.provider == "VirusTotal":
                ratio = ti.malicious_count / max(ti.total_engines, 1)
                if ti.malicious_count >= 5 or ratio >= 0.08:
                    pts = min(90.0, 45.0 + ti.malicious_count * 2.0)
                    critical_override_pts += pts
                    reasons.append(ScoreReason("threat_intel", pts, "HIGH", ti.detail))
                elif ti.malicious_count >= 2:
                    critical_override_pts += 20.0
                    reasons.append(ScoreReason("threat_intel", 20.0, "MEDIUM", ti.detail))

    heuristic_total = structural_pts + capability_pts + indicator_pts + yara_pts

    unsigned_boost = 0.0
    if signature.status == "UNSIGNED" and heuristic_total >= 25.0:
        unsigned_boost = 8.0
        reasons.append(
            ScoreReason(
                "signature",
                8.0,
                "INFO",
                "Unsigned binary exhibiting suspicious behavioral/structural indicators.",
            )
        )

    raw_score = heuristic_total + unsigned_boost + critical_override_pts
    calibrated = (heuristic_total + unsigned_boost) * dampening + critical_override_pts
    final_score = int(round(max(0.0, min(100.0, calibrated))))

    if final_score < 20:
        if signature.status == "VALID":
            if is_upx_packed:
                verdict = "TRUSTED / CLEAN (UPX PACKED)"
            elif is_packed:
                verdict = "TRUSTED / CLEAN (PACKED)"
            else:
                verdict = "TRUSTED / CLEAN"
        else:
            verdict = "CLEAN / LOW RISK"
    elif final_score < 45:
        verdict = "SUSPICIOUS (REVIEW RECOMMENDED)"
    elif final_score < 70:
        verdict = "HIGH RISK"
    else:
        verdict = "LIKELY MALICIOUS"

    if any(ti.found and ti.malicious_count >= 5 for ti in threat_intel) or signature.status == "HASH_MISMATCH":
        confidence = "HIGH"
    elif signature.status == "VALID" and final_score < 20:
        confidence = "HIGH"
    elif final_score >= 65 or final_score <= 10:
        confidence = "MEDIUM-HIGH"
    else:
        confidence = "MEDIUM"

    return RiskAssessment(
        score=final_score,
        verdict=verdict,
        confidence=confidence,
        raw_score=round(raw_score, 2),
        dampening_factor=dampening,
        category_scores={
            "structural": round(structural_pts, 2),
            "capability": round(capability_pts, 2),
            "indicator": round(indicator_pts, 2),
            "yara": round(yara_pts, 2),
            "critical_override": round(critical_override_pts, 2),
        },
        reasons=reasons,
    )
