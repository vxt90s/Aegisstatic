from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import List, Optional

from .models import ThreatIntelResult


def lookup_virustotal(sha256: str, api_key: str) -> ThreatIntelResult:
    """Hash-only VirusTotal v3 lookup (never uploads the binary file)."""
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            attrs = payload.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            total = sum(int(v) for v in stats.values()) if isinstance(stats, dict) else 0
            label = attrs.get("popular_threat_classification", {}).get("suggested_threat_label")
            return ThreatIntelResult(
                provider="VirusTotal",
                queried=True,
                found=True,
                malicious_count=mal,
                total_engines=total,
                malware_family=label,
                detail=f"{mal}/{total} engines flagged this hash.",
            )
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return ThreatIntelResult(
                provider="VirusTotal",
                queried=True,
                found=False,
                detail="SHA-256 hash not found in VirusTotal database.",
            )
        return ThreatIntelResult(provider="VirusTotal", queried=True, detail=f"HTTP {e.code}")
    except Exception as e:
        return ThreatIntelResult(provider="VirusTotal", queried=True, detail=f"Lookup error: {e}")


def lookup_malwarebazaar(sha256: str) -> ThreatIntelResult:
    """Hash-only abuse.ch MalwareBazaar lookup (no API key required)."""
    url = "https://mb-api.abuse.ch/api/v1/"
    body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"User-Agent": "Aegisstatic/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            if payload.get("query_status") == "ok" and payload.get("data"):
                entry = payload["data"][0]
                sig = entry.get("signature") or "Known Malware"
                return ThreatIntelResult(
                    provider="MalwareBazaar",
                    queried=True,
                    found=True,
                    malicious_count=1,
                    total_engines=1,
                    malware_family=sig,
                    detail=f"Confirmed malware sample in MalwareBazaar (family: {sig}).",
                )
            return ThreatIntelResult(
                provider="MalwareBazaar",
                queried=True,
                found=False,
                detail="Hash not found in MalwareBazaar.",
            )
    except Exception as e:
        return ThreatIntelResult(provider="MalwareBazaar", queried=True, detail=f"Lookup error: {e}")


def run_threat_intel(
    sha256: str,
    vt_api_key: Optional[str] = None,
    use_malwarebazaar: bool = False,
) -> List[ThreatIntelResult]:
    results: List[ThreatIntelResult] = []
    if vt_api_key:
        results.append(lookup_virustotal(sha256, vt_api_key))
    if use_malwarebazaar:
        results.append(lookup_malwarebazaar(sha256))
    return results
