from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Hashes:
    md5: str
    sha1: str
    sha256: str
    imphash: Optional[str] = None


@dataclass
class SectionInfo:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: float
    max_window_entropy: float
    is_executable: bool
    is_writable: bool
    is_readable: bool
    flags_text: str
    anomalies: List[str] = field(default_factory=list)


@dataclass
class SignatureInfo:
    status: str  # VALID, UNSIGNED, HASH_MISMATCH, NOT_TRUSTED, UNVERIFIED_NON_WINDOWS, ERROR
    signature_type: str = "None"  # Authenticode, Catalog, EmbeddedBlobOnly, None
    is_os_binary: bool = False
    is_trusted_vendor: bool = False
    is_ev_cert: bool = False
    signer_subject: Optional[str] = None
    issuer: Optional[str] = None
    thumbprint: Optional[str] = None
    has_embedded_cert_table: bool = False
    cert_table_offset: int = 0
    cert_table_size: int = 0
    trailing_data_after_cert: int = 0
    detail: str = ""


@dataclass
class CapabilityFinding:
    id: str
    name: str
    severity: str  # HIGH, MEDIUM, INFO
    mitre_id: str
    mitre_tactic: str
    matched_apis: List[str]
    description: str


@dataclass
class IndicatorFinding:
    category: str
    severity: str  # HIGH, MEDIUM, INFO
    value: str
    description: str


@dataclass
class OverlayInfo:
    present: bool = False
    offset: int = 0
    size: int = 0
    entropy: float = 0.0
    contains_pe_header: bool = False
    contains_archive_magic: bool = False
    archive_type: Optional[str] = None


@dataclass
class PEInfo:
    is_pe: bool
    parser_backend: str
    architecture: str = "Unknown"
    subsystem: str = "Unknown"
    is_dll: bool = False
    is_driver: bool = False
    is_dotnet: bool = False
    compile_timestamp: Optional[int] = None
    compile_time_utc: Optional[str] = None
    entry_point_rva: int = 0
    entry_point_section: Optional[str] = None
    image_base: int = 0
    checksum_header: int = 0
    checksum_valid: Optional[bool] = None
    pdb_path: Optional[str] = None
    has_rich_header: bool = False
    tls_callbacks: List[int] = field(default_factory=list)
    sections: List[SectionInfo] = field(default_factory=list)
    imports: Dict[str, List[str]] = field(default_factory=dict)
    delay_imports: Dict[str, List[str]] = field(default_factory=dict)
    exports: List[str] = field(default_factory=list)
    total_import_count: int = 0
    overlay: OverlayInfo = field(default_factory=OverlayInfo)
    cert_table_offset: int = 0
    cert_table_size: int = 0
    malformed_pe: bool = False
    header_anomalies: List[str] = field(default_factory=list)
    version_info: Dict[str, str] = field(default_factory=dict)


@dataclass
class ScoreReason:
    category: str
    points: float
    severity: str
    message: str


@dataclass
class RiskAssessment:
    score: int
    verdict: str
    confidence: str
    raw_score: float
    dampening_factor: float
    category_scores: Dict[str, float] = field(default_factory=dict)
    reasons: List[ScoreReason] = field(default_factory=list)


@dataclass
class ThreatIntelResult:
    provider: str
    queried: bool = False
    found: bool = False
    malicious_count: int = 0
    total_engines: int = 0
    malware_family: Optional[str] = None
    detail: str = ""



@dataclass
class YaraScanInfo:
    engine: str = "none"  # yara-x, yara-python, none
    rule_files_loaded: int = 0
    rule_files_failed: int = 0
    warnings: List[str] = field(default_factory=list)
    detected_families: List[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    tool_version: str
    analyzed_at_utc: str
    file_path: str
    file_name: str
    file_size: int
    file_entropy: float
    hashes: Hashes
    pe: PEInfo
    signature: SignatureInfo
    capabilities: List[CapabilityFinding] = field(default_factory=list)
    indicators: List[IndicatorFinding] = field(default_factory=list)
    suspicious_urls: List[str] = field(default_factory=list)
    suspicious_ips: List[str] = field(default_factory=list)
    filtered_benign_url_count: int = 0
    yara_matches: List[Dict[str, Any]] = field(default_factory=list)
    yara_info: YaraScanInfo = field(default_factory=YaraScanInfo)
    threat_intel: List[ThreatIntelResult] = field(default_factory=list)
    risk: Optional[RiskAssessment] = None
    scan_duration_secs: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
