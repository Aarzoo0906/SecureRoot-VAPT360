"""Scanner adapter architecture (Day 9): contract, registry, schemas.

No adapter in this package executes a tool. See `registry` for what is
registered versus implemented.
"""
from app.scanners.base import AdapterCapabilities, PlannedAdapter, ScannerAdapter
from app.scanners.errors import (
    AdapterError,
    AdapterUnavailable,
    ErrorCategory,
    ExecutionTimeout,
    InvalidConfiguration,
    InvalidScannerOutput,
    OutputParsingFailure,
    ScannerExecutionFailure,
    UnsupportedScannerVersion,
    UnsupportedTarget,
)
from app.scanners.registry import AdapterRegistry, DuplicateAdapter, UnknownAdapter, registry
from app.scanners.schemas import (
    AdapterResult,
    Confidence,
    CvssInfo,
    ErrorInfo,
    EvidenceReference,
    ExecutionMode,
    ExecutionRequest,
    ExecutionStatus,
    NormalizedFinding,
    RawOutput,
    ScanTarget,
    SummaryStatistics,
)
from app.scanners.identity import (
    FINGERPRINT_VERSION,
    compute_correlation_key,
    compute_finding_fingerprint,
    normalize_location,
)
from app.scanners.severity import map_severity, severity_from_cvss

__all__ = [
    "AdapterCapabilities", "PlannedAdapter", "ScannerAdapter",
    "AdapterError", "AdapterUnavailable", "ErrorCategory", "ExecutionTimeout",
    "InvalidConfiguration", "InvalidScannerOutput", "OutputParsingFailure",
    "ScannerExecutionFailure", "UnsupportedScannerVersion", "UnsupportedTarget",
    "AdapterRegistry", "DuplicateAdapter", "UnknownAdapter", "registry",
    "AdapterResult", "Confidence", "CvssInfo", "ErrorInfo", "EvidenceReference",
    "ExecutionMode", "ExecutionRequest", "ExecutionStatus", "NormalizedFinding",
    "RawOutput", "ScanTarget", "SummaryStatistics",
    "FINGERPRINT_VERSION", "compute_correlation_key", "compute_finding_fingerprint", "normalize_location",
    "map_severity", "severity_from_cvss",
]
