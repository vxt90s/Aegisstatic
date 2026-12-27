from __future__ import annotations

import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Optional

from .models import PEInfo, SignatureInfo

# Major publishers trusted ONLY after the OS cryptographically verifies the certificate chain.
TRUSTED_VENDOR_PATTERNS = (
    "cn=microsoft corporation",
    "cn=microsoft windows",
    "cn=microsoft windows publisher",
    "cn=microsoft code signing",
    "cn=google llc",
    "cn=mozilla corporation",
    "cn=apple inc.",
    "cn=valve corp.",
    "cn=adobe inc.",
    "cn=nvidia corporation",
    "cn=intel corporation",
    "cn=advanced micro devices",
    "cn=python software foundation",
    "cn=github, inc.",
    "cn=cloudflare, inc.",
    "cn=oracle america, inc.",
    "cn=cisco systems, inc.",
)

# Standard CA/Browser Forum Extended Validation (EV) Code-Signing Subject OIDs
EV_SUBJECT_MARKERS = (
    "oid.2.5.4.15=private organization",
    "2.5.4.15=private organization",
    "businesscategory=private organization",
    "oid.1.3.6.1.4.1.311.60.2.1.3=",
    "1.3.6.1.4.1.311.60.2.1.3=",
)


def _is_trusted_vendor(subject: Optional[str], is_os_binary: bool) -> bool:
    if is_os_binary:
        return True
    if not subject:
        return False
    low = subject.lower()
    return any(pat in low for pat in TRUSTED_VENDOR_PATTERNS)


def is_ev_subject(subject: Optional[str]) -> bool:
    """Detect Extended Validation (EV) organization markers in an X.509 certificate subject."""
    if not subject:
        return False
    low = subject.lower()
    return any(marker in low for marker in EV_SUBJECT_MARKERS)


def _check_windows_authenticode(file_path: Path) -> Optional[dict]:
    """Verify BOTH embedded Authenticode and Windows .cat Catalog signatures via WinTrust/PowerShell.

    Also inspects the signer certificate's Certificate Policies extension for
    CA/Browser Forum EV Code Signing OID (2.23.140.1.3).
    Passes target file strictly through an environment variable to prevent any
    command-line escaping or injection issues with malicious filenames.
    """
    ps_script = (
        "$sig = Get-AuthenticodeSignature -LiteralPath $env:AEGISSTATIC_TARGET; "
        "$isEvPolicy = $false; "
        "if ($sig.SignerCertificate) { "
        "  foreach ($ext in $sig.SignerCertificate.Extensions) { "
        "    if ($ext.Oid.Value -eq '2.5.29.32' -and $ext.Format($false) -match '2\.23\.140\.1\.3') { $isEvPolicy = $true } "
        "  } "
        "}; "
        "$obj = [PSCustomObject]@{"
        "Status = $sig.Status.ToString();"
        "SignatureType = $sig.SignatureType.ToString();"
        "IsOSBinary = [bool]$sig.IsOSBinary;"
        "IsEvPolicy = [bool]$isEvPolicy;"
        "SignerSubject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null };"
        "Issuer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Issuer } else { $null };"
        "Thumbprint = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { $null };"
        "StatusMessage = $sig.StatusMessage"
        "}; "
        "$obj | ConvertTo-Json -Compress"
    )
    env = os.environ.copy()
    env["AEGISSTATIC_TARGET"] = str(file_path.resolve())
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            capture_output=True,
            text=True,
            timeout=12,
            env=env,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout.strip())
    except Exception:
        return None
    return None


def verify_signature(file_path: Path, data, pe_info: PEInfo) -> SignatureInfo:
    """Verify PE digital signature (embedded Authenticode + Windows catalog .cat)."""
    cert_off = pe_info.cert_table_offset
    cert_size = pe_info.cert_table_size
    has_cert_table = cert_off > 0 and cert_size > 0 and cert_off < len(data)

    # Detect suspicious unverified non-zero data appended AFTER the certificate table
    trailing_bytes = 0
    if has_cert_table:
        cert_end = cert_off + cert_size
        if cert_end < len(data):
            tail_len = len(data) - cert_end
            probe = bytes(data[cert_end : min(len(data), cert_end + 65536)])
            if any(b != 0 for b in probe) or (
                tail_len > 65536 and any(b != 0 for b in bytes(data[len(data) - 4096 :]))
            ):
                trailing_bytes = tail_len

    if platform.system() == "Windows":
        win_res = _check_windows_authenticode(file_path)
        if win_res:
            raw_status = str(win_res.get("Status", "UnknownError"))
            sig_type = str(win_res.get("SignatureType", "None"))
            is_os = bool(win_res.get("IsOSBinary", False))
            is_ev_policy = bool(win_res.get("IsEvPolicy", False))
            subject = win_res.get("SignerSubject")
            issuer = win_res.get("Issuer")
            thumb = win_res.get("Thumbprint")
            msg = str(win_res.get("StatusMessage", ""))

            status_map = {
                "Valid": "VALID",
                "NotSigned": "UNSIGNED",
                "HashMismatch": "HASH_MISMATCH",
                "NotTrusted": "NOT_TRUSTED",
                "Incompatible": "NOT_TRUSTED",
                "NotSupportedFileFormat": "UNSIGNED",
            }
            norm_status = status_map.get(raw_status, "ERROR")
            trusted_vendor = norm_status == "VALID" and _is_trusted_vendor(subject, is_os)
            ev_cert = norm_status == "VALID" and (is_ev_policy or is_ev_subject(subject))

            return SignatureInfo(
                status=norm_status,
                signature_type=sig_type,
                is_os_binary=is_os,
                is_trusted_vendor=trusted_vendor,
                is_ev_cert=ev_cert,
                signer_subject=subject,
                issuer=issuer,
                thumbprint=thumb,
                has_embedded_cert_table=has_cert_table,
                cert_table_offset=cert_off,
                cert_table_size=cert_size,
                trailing_data_after_cert=trailing_bytes,
                detail=msg,
            )

    # Non-Windows fallback: never blindly trust an unverified PKCS#7 blob
    if has_cert_table:
        return SignatureInfo(
            status="UNVERIFIED_NON_WINDOWS",
            signature_type="EmbeddedBlobOnly",
            has_embedded_cert_table=True,
            cert_table_offset=cert_off,
            cert_table_size=cert_size,
            trailing_data_after_cert=trailing_bytes,
            detail="Embedded Authenticode blob present, but OS chain verification requires Windows.",
        )

    return SignatureInfo(
        status="UNSIGNED",
        signature_type="None",
        has_embedded_cert_table=False,
        detail="No embedded digital signature found.",
    )
