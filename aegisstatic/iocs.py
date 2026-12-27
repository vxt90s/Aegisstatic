from __future__ import annotations

import ipaddress
import re
from typing import List, Optional, Set, Tuple
from urllib.parse import urlparse

from .models import IndicatorFinding

ASCII_STR_RE = re.compile(rb"[\x20-\x7E]{5,240}")
UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7E]\x00){5,240}")

URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,220}", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

# Detects ASN.1 DER SEQUENCE tag (0x30 = '0') + length byte bleeding into non-null-terminated X.509 URLs
# Example: "http://ocsp.digicert.com0A" -> "http://ocsp.digicert.com"
ASN1_TLD_BLEED_RE = re.compile(
    r"^(https?://[A-Za-z0-9.-]+\.(?:com|org|net|edu|gov|io|ms|crt|crl|cer|p7b))0[A-Za-z0-9]{0,3}$",
    re.IGNORECASE,
)

# Standard non-malicious infrastructure embedded in virtually every signed Windows/commercial binary
BENIGN_DOMAIN_SUFFIXES = (
    "schemas.microsoft.com",
    "schemas.xmlsoap.org",
    "w3.org",
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "msn.com",
    "live.com",
    "office.com",
    "aka.ms",
    "msecnd.net",
    "msocsp.com",
    "digicert.com",
    "sectigo.com",
    "verisign.com",
    "symantec.com",
    "globalsign.com",
    "thawte.com",
    "entrust.net",
    "comodoca.com",
    "usertrust.com",
    "identrust.com",
    "letsencrypt.org",
    "pki.goog",
    "googleapis.com",
    "google.com",
    "mozilla.org",
    "apple.com",
    "adobe.com",
    "github.com",
    "openssl.org",
    "python.org",
    "example.com",
    "example.org",
    "localhost",
)

# High-signal malicious / destructive command patterns (rare in legitimate user apps)
HIGH_SIGNAL_PATTERNS = [
    (
        "Shadow Copy Deletion",
        "HIGH",
        re.compile(r"vssadmin(?:\.exe)?\s+delete\s+shadows", re.IGNORECASE),
        "Deletes Windows Volume Shadow Copies (classic ransomware behavior).",
    ),
    (
        "Shadow Copy WMIC/PowerShell Wipe",
        "HIGH",
        re.compile(r"(?:wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog)", re.IGNORECASE),
        "Deletes backup catalogs or shadow copies to prevent recovery.",
    ),
    (
        "Boot Recovery Disabled",
        "HIGH",
        re.compile(
            r"bcdedit(?:\.exe)?\s+/set\s+.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)",
            re.IGNORECASE,
        ),
        "Disables Windows startup recovery (common in ransomware).",
    ),
    (
        "Windows Defender Tampering",
        "HIGH",
        re.compile(
            r"(?:Set-MpPreference|Add-MpPreference).*(?:DisableRealtimeMonitoring|DisableBehaviorMonitoring|ExclusionPath|DisableIOAVProtection)",
            re.IGNORECASE,
        ),
        "Attempts to disable Windows Defender protection or add AV exclusions.",
    ),
    (
        "Obfuscated / Hidden PowerShell Execution",
        "HIGH",
        re.compile(
            r"powershell(?:\.exe)?\s+.*(?:-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden.*(?:downloadstring|iex|invoke-expression))",
            re.IGNORECASE,
        ),
        "Executes hidden or Base64-encoded PowerShell payload.",
    ),
    (
        "Discord / Telegram Exfiltration Webhook",
        "HIGH",
        re.compile(r"(?:discord(?:app)?\.com/api/webhooks/\d+/|api\.telegram\.org/bot[0-9]{6,}:)", re.IGNORECASE),
        "Hardcoded Discord webhook or Telegram Bot token commonly used by infostealers.",
    ),
    (
        "Tor .onion C2 Address",
        "HIGH",
        re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE),
        "References a Tor hidden service (.onion), commonly used for ransomware/C2.",
    ),
    (
        "Browser Credential / Wallet Targeting",
        "MEDIUM",
        re.compile(
            r"(?:\\Google\\Chrome\\User Data\\Default\\Login Data|\\AppData\\Roaming\\Exodus\\exodus\.wallet|\\Electrum\\wallets)",
            re.IGNORECASE,
        ),
        "Targets browser saved passwords or cryptocurrency wallet storage paths.",
    ),
]


def _slice_excluding(data, start: int, end: int, exclude_range: Optional[Tuple[int, int]]) -> List[bytes]:
    if end <= start:
        return []
    if exclude_range is None:
        return [bytes(data[start:end])]
    ex_s, ex_e = exclude_range
    if ex_e <= start or ex_s >= end:
        return [bytes(data[start:end])]
    out: List[bytes] = []
    if ex_s > start:
        out.append(bytes(data[start : min(end, ex_s)]))
    if ex_e < end:
        out.append(bytes(data[max(start, ex_e) : end]))
    return out


def extract_strings(
    data,
    max_scan_bytes: int = 6 * 1024 * 1024,
    exclude_range: Optional[Tuple[int, int]] = None,
) -> Set[str]:
    """Extract unique ASCII and UTF-16LE strings (memory-safe on huge files).

    Scans up to max_scan_bytes from the start plus a 512 KB tail probe on
    large binaries, while excluding the PE Authenticode Security Directory
    so X.509 ASN.1 DER certificate URLs never pollute IOC results.
    """
    total = len(data)
    head_end = min(total, max_scan_bytes)
    chunks: List[bytes] = _slice_excluding(data, 0, head_end, exclude_range)

    # For large files, also probe the final 512 KB (excluding cert table)
    if total > max_scan_bytes:
        tail_start = max(head_end, total - 512 * 1024)
        chunks.extend(_slice_excluding(data, tail_start, total, exclude_range))

    results: Set[str] = set()
    for chunk in chunks:
        for m in ASCII_STR_RE.finditer(chunk):
            s = m.group(0).decode("ascii", errors="ignore").strip()
            if len(s) >= 5:
                results.add(s)

        for m in UTF16LE_STR_RE.finditer(chunk):
            s = m.group(0).decode("utf-16le", errors="ignore").strip()
            if len(s) >= 5:
                results.add(s)

    return results


def _clean_url(raw_url: str) -> str:
    u = raw_url.rstrip('.,;"\')>]}')
    m = ASN1_TLD_BLEED_RE.match(u)
    if m:
        u = m.group(1)
    return u


def _is_benign_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return True
    for suffix in BENIGN_DOMAIN_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True
    return False


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
        if ip_str.startswith("0.") or ip_str.endswith(".0"):
            return False
        return True
    except ValueError:
        return False


def analyze_strings_and_iocs(
    strings: Set[str],
) -> Tuple[List[IndicatorFinding], List[str], List[str], int]:
    """Analyze strings for high-signal malicious indicators while filtering benign noise."""
    indicators: List[IndicatorFinding] = []
    suspicious_urls: Set[str] = set()
    suspicious_ips: Set[str] = set()
    benign_url_count = 0
    seen_patterns: Set[str] = set()

    for s in strings:
        for label, sev, regex, desc in HIGH_SIGNAL_PATTERNS:
            if label in seen_patterns:
                continue
            m = regex.search(s)
            if m:
                seen_patterns.add(label)
                indicators.append(
                    IndicatorFinding(
                        category=label,
                        severity=sev,
                        value=m.group(0)[:160],
                        description=desc,
                    )
                )

        if "http://" in s.lower() or "https://" in s.lower():
            for u in URL_RE.findall(s):
                u_clean = _clean_url(u)
                try:
                    parsed = urlparse(u_clean)
                    host = (parsed.hostname or "").lower()
                except Exception:
                    continue
                if not host or "." not in host:
                    continue
                if _is_benign_host(host):
                    benign_url_count += 1
                    continue

                suspicious_urls.add(u_clean)
                if _is_public_ip(host) and f"RAW_IP_URL:{host}" not in seen_patterns:
                    seen_patterns.add(f"RAW_IP_URL:{host}")
                    suspicious_ips.add(host)
                    indicators.append(
                        IndicatorFinding(
                            category="Direct Public-IP URL (Possible C2)",
                            severity="HIGH",
                            value=u_clean[:160],
                            description="Connects directly to a hardcoded public IP address over HTTP(S) without a domain.",
                        )
                    )

        if "." in s and any(ch.isdigit() for ch in s):
            for ip in IPV4_RE.findall(s):
                if ip.startswith(("1.", "2.", "3.", "4.", "5.", "6.", "7.", "8.", "9.")) and "http" not in s.lower():
                    continue
                if _is_public_ip(ip):
                    suspicious_ips.add(ip)

    return (
        indicators,
        sorted(suspicious_urls)[:40],
        sorted(suspicious_ips)[:30],
        benign_url_count,
    )
