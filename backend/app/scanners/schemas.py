"""Public contract schemas shared by every scanner adapter.

Design rules
------------
* `NormalizedFinding` is what an adapter reports about one issue. It carries
  no status and no history: those belong to the persisted `Finding`. Identity
  (fingerprint, correlation) is computed centrally in `app.scanners.identity`
  from the fields here; adapters do not compute their own.
* Nothing in these models may carry secrets, raw command lines or unbounded
  scanner output. Metadata is a flat map of scalars with secret-like keys
  rejected; evidence is *metadata about* evidence, never its content.
* Absent source data stays absent: no CVSS score, CWE or CVE is ever invented.
"""
import enum
import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import AssetType, Confidence, ScanModule, Severity
from app.scanners.errors import ErrorCategory
from app.scanners.identity import compute_finding_fingerprint
from app.scanners.inventory import NetworkInventory
from app.schemas.asset import SECRET_KEY_MARKERS

MAX_METADATA_KEYS = 30
MAX_RAW_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MiB; workers must truncate before this
MAX_ARGUMENT_LENGTH = 512
_SHELL_META = re.compile(r"[;&|`$<>\n\r\x00]")
_CWE = re.compile(r"^CWE-\d{1,6}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CVSS_VECTOR = re.compile(r"^(CVSS:[234]\.\d/)?[A-Za-z]{1,3}:[A-Za-z0-9]+(/[A-Za-z]{1,3}:[A-Za-z0-9.]+)*$")


# --------------------------------------------------------------------------
# Enums
# --------------------------------------------------------------------------
class ExecutionStatus(str, enum.Enum):
    """Outcome of one adapter run. `SUCCEEDED` with zero findings is a clean
    result, not an error; every other value carries an `ErrorInfo`."""

    SUCCEEDED = "succeeded"
    INVALID_CONFIGURATION = "invalid_configuration"
    UNSUPPORTED_TARGET = "unsupported_target"
    ADAPTER_UNAVAILABLE = "adapter_unavailable"
    TIMED_OUT = "timed_out"
    EXECUTION_FAILED = "execution_failed"
    PARSING_FAILED = "parsing_failed"
    INVALID_OUTPUT = "invalid_output"
    UNSUPPORTED_VERSION = "unsupported_version"
    INTERRUPTED = "interrupted"
    TARGET_UNREACHABLE = "target_unreachable"


STATUS_FOR_CATEGORY: dict[ErrorCategory, ExecutionStatus] = {
    ErrorCategory.INVALID_CONFIGURATION: ExecutionStatus.INVALID_CONFIGURATION,
    ErrorCategory.UNSUPPORTED_TARGET: ExecutionStatus.UNSUPPORTED_TARGET,
    ErrorCategory.ADAPTER_UNAVAILABLE: ExecutionStatus.ADAPTER_UNAVAILABLE,
    ErrorCategory.EXECUTION_TIMEOUT: ExecutionStatus.TIMED_OUT,
    ErrorCategory.SCANNER_EXECUTION_FAILURE: ExecutionStatus.EXECUTION_FAILED,
    ErrorCategory.OUTPUT_PARSING_FAILURE: ExecutionStatus.PARSING_FAILED,
    ErrorCategory.INVALID_SCANNER_OUTPUT: ExecutionStatus.INVALID_OUTPUT,
    ErrorCategory.UNSUPPORTED_SCANNER_VERSION: ExecutionStatus.UNSUPPORTED_VERSION,
    ErrorCategory.EXECUTION_INTERRUPTED: ExecutionStatus.INTERRUPTED,
    ErrorCategory.TARGET_UNREACHABLE: ExecutionStatus.TARGET_UNREACHABLE,
}


class ExecutionMode(str, enum.Enum):
    SUBPROCESS = "subprocess"   # argv execution of an installed tool
    HTTP_API = "http_api"       # tool exposes a local API (ZAP, MobSF)
    IMPORT = "import"           # results file uploaded/imported, nothing runs


# --------------------------------------------------------------------------
# Shared validators
# --------------------------------------------------------------------------
def _check_flat_metadata(value: dict[str, Any]) -> dict[str, Any]:
    if len(value) > MAX_METADATA_KEYS:
        raise ValueError(f"at most {MAX_METADATA_KEYS} metadata keys")
    for key, item in value.items():
        lowered = key.lower()
        if any(marker in lowered for marker in SECRET_KEY_MARKERS):
            raise ValueError(f"metadata must not contain credentials (key '{key}')")
        if item is not None and not isinstance(item, (str, int, float, bool)):
            raise ValueError(f"metadata value for '{key}' must be a scalar")
        if isinstance(item, str) and len(item) > 500:
            raise ValueError(f"metadata value for '{key}' is too long")
    return value


# --------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------
class ScanTarget(BaseModel):
    """What an adapter is pointed at. Built by the worker from an *approved*
    asset; adapters never construct one from user input."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: uuid.UUID
    project_id: uuid.UUID
    asset_type: AssetType
    target: str = Field(min_length=1, max_length=500)
    # Non-secret per-type attributes already validated by the inventory.
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("attributes")
    @classmethod
    def _attributes_safe(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _check_flat_metadata(value)


class ExecutionRequest(BaseModel):
    """Everything a worker needs to run one job, prepared server-side.

    `arguments` is an argv token list for subprocess adapters (never a shell
    string); each token is checked for shell metacharacters. Tokens must come
    from the adapter's own allow-listed vocabulary plus the validated target.
    Import/HTTP adapters leave it empty."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: uuid.UUID
    scanner_id: str = Field(min_length=1, max_length=100)
    module: ScanModule
    target: ScanTarget
    config: dict[str, Any]
    execution_mode: ExecutionMode
    arguments: list[str] = Field(default_factory=list, max_length=64)
    timeout_seconds: int = Field(ge=30, le=8 * 3600)
    prepared_at: datetime

    @field_validator("arguments")
    @classmethod
    def _argv_tokens_safe(cls, value: list[str]) -> list[str]:
        for token in value:
            if not token or len(token) > MAX_ARGUMENT_LENGTH:
                raise ValueError("argument tokens must be 1-512 characters")
            if _SHELL_META.search(token):
                raise ValueError("argument tokens must not contain shell metacharacters")
        return value

    @field_validator("config")
    @classmethod
    def _config_safe(cls, value: dict[str, Any]) -> dict[str, Any]:
        for key in value:
            if any(marker in key.lower() for marker in SECRET_KEY_MARKERS):
                raise ValueError(f"config must not contain credentials (key '{key}')")
        return value

    @field_validator("prepared_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("prepared_at must be timezone-aware")
        return value


class RawOutput(BaseModel):
    """What `execute` hands to `parse`. Bounded; the worker stores the full
    artefact under evidence control and passes at most this much here."""

    model_config = ConfigDict(extra="forbid")

    format: Literal["json", "jsonl", "xml", "sarif", "text", "csv"]
    content: str = Field(max_length=MAX_RAW_OUTPUT_BYTES)
    scanner_version: str | None = Field(default=None, max_length=50)
    produced_at: datetime | None = None
    truncated: bool = False


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------
class CvssInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal["2.0", "3.0", "3.1", "4.0"]
    base_score: float = Field(ge=0, le=10)
    vector: str | None = Field(default=None, max_length=200)

    @field_validator("vector")
    @classmethod
    def _vector_shape(cls, value: str | None) -> str | None:
        if value is not None and not _CVSS_VECTOR.match(value):
            raise ValueError("vector does not look like a CVSS vector string")
        return value


class EvidenceReference(BaseModel):
    """Pointer to evidence held under controlled storage. Never the content."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["request", "response", "screenshot", "log", "file", "raw_output", "excerpt"]
    reference: str = Field(min_length=1, max_length=300)
    content_type: str | None = Field(default=None, max_length=100)
    size_bytes: int | None = Field(default=None, ge=0)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    # Short, already-redacted excerpt suitable for a report.
    excerpt: str | None = Field(default=None, max_length=2000)

    @field_validator("reference")
    @classmethod
    def _reference_safe(cls, value: str) -> str:
        if ".." in value or value.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", value):
            raise ValueError("reference must be a storage key, not a filesystem path")
        return value


class NormalizedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=20_000)
    severity: Severity
    # Where the severity came from; "default" means the scanner gave none and
    # the adapter fell back to informational rather than inventing a rating.
    severity_source: Literal["scanner", "cvss", "default"] = "scanner"
    # The tool's own label before mapping ("Medium", "2", "info"); None when
    # the tool gave none. Persisted so the mapping stays auditable.
    scanner_severity: str | None = Field(default=None, max_length=32)
    confidence: Confidence = Confidence.UNKNOWN
    asset_id: uuid.UUID
    # Endpoint, host:port, file path, resource id... (Finding.location)
    location: str | None = Field(default=None, max_length=500)
    scanner: str = Field(min_length=1, max_length=100)
    # The scanner's own id for this issue type (Finding.scanner_reference).
    scanner_finding_id: str | None = Field(default=None, max_length=255)
    # What separates two findings of the same rule at the same location when
    # they are different problems: the affected parameter (ZAP), the matcher
    # (Nuclei). Part of the fingerprint. Never a value, only a name.
    identity_extra: str | None = Field(default=None, max_length=100)
    cwe_id: str | None = None
    cve_ids: list[str] = Field(default_factory=list, max_length=50)
    cvss: CvssInfo | None = None
    remediation: str | None = Field(default=None, max_length=20_000)
    references: list[str] = Field(default_factory=list, max_length=50)
    evidence: list[EvidenceReference] = Field(default_factory=list, max_length=50)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    # Stable identity across runs, computed by app.scanners.identity when
    # omitted (adapters omit it). Persistence recomputes it with the asset's
    # type and target, so a value supplied here is never authoritative.
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    # Opaque pointer into the raw output (array index, XML id...).
    raw_reference: str | None = Field(default=None, max_length=200)
    synthetic: bool = False

    @field_validator("identity_extra")
    @classmethod
    def _extra(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = " ".join(value.split())
        return value or None

    @field_validator("cwe_id")
    @classmethod
    def _cwe(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().upper()
        if not _CWE.match(value):
            raise ValueError("cwe_id must look like CWE-79")
        return value

    @field_validator("cve_ids")
    @classmethod
    def _cves(cls, value: list[str]) -> list[str]:
        cleaned = []
        for item in value:
            item = item.strip().upper()
            if not _CVE.match(item):
                raise ValueError(f"invalid CVE id '{item}'")
            if item not in cleaned:
                cleaned.append(item)
        return cleaned

    @field_validator("references")
    @classmethod
    def _refs(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item.startswith(("http://", "https://")) or len(item) > 500 or any(c.isspace() for c in item):
                raise ValueError("references must be http(s) URLs")
        return value

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware")
        return value

    @model_validator(mode="after")
    def _finish(self) -> "NormalizedFinding":
        if self.first_seen and self.last_seen and self.last_seen < self.first_seen:
            raise ValueError("last_seen must not precede first_seen")
        if self.cvss is None and self.severity_source == "cvss":
            raise ValueError("severity_source=cvss requires cvss")
        if self.fingerprint is None:
            self.fingerprint = compute_finding_fingerprint(
                asset_id=self.asset_id, scanner=self.scanner, rule_id=self.scanner_finding_id,
                title=self.title, location=self.location, identity_extra=self.identity_extra,
            )
        return self

    @property
    def cvss_score(self) -> float | None:
        """Convenience matching Finding.cvss_score."""
        return self.cvss.base_score if self.cvss else None


# --------------------------------------------------------------------------
# Result
# --------------------------------------------------------------------------
class ErrorInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: ErrorCategory
    detail: str = Field(min_length=1, max_length=300)


class SummaryStatistics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int = Field(ge=0)
    by_severity: dict[Severity, int]

    @classmethod
    def of(cls, findings: list[NormalizedFinding]) -> "SummaryStatistics":
        counts = {s: 0 for s in Severity}
        for f in findings:
            counts[f.severity] += 1
        return cls(total=len(findings), by_severity=counts)


class ContainerImageOutput(BaseModel):
    """Phase 3: what a container scan produced besides findings (it produces none itself): the verified image
    identity and the scanner's SBOM. The SBOM bytes never appear in a serialised result (exclude=True); the worker
    stores them in container_image_scan_results in the job's completion transaction."""

    model_config = ConfigDict(extra="forbid")

    image_reference: str = Field(min_length=1, max_length=500)
    registry_host: str = Field(min_length=1, max_length=260)
    repository: str = Field(min_length=1, max_length=255)
    tag: str | None = Field(default=None, max_length=128)
    requested_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    resolved_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    index_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    manifest_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    config_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    manifest_media_type: str = Field(min_length=1, max_length=100)
    platform: Literal["linux/amd64", "linux/arm64"]
    layer_count: int = Field(ge=1)
    compressed_bytes: int = Field(ge=0)
    uncompressed_bytes: int = Field(ge=0)
    sbom_format: Literal["cyclonedx-json"] = "cyclonedx-json"
    sbom_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    sbom: bytes = Field(exclude=True, repr=False, min_length=1)

    @model_validator(mode="after")
    def _verified(self) -> "ContainerImageOutput":
        if self.requested_digest is not None and self.requested_digest != self.resolved_digest:
            raise ValueError("a pinned digest must equal the resolved digest")
        import hashlib
        if hashlib.sha256(self.sbom).hexdigest() != self.sbom_sha256:
            raise ValueError("sbom_sha256 does not match the SBOM bytes")
        return self


class AdapterResult(BaseModel):
    """The one thing every adapter returns. Safe to serialise to API clients."""

    model_config = ConfigDict(extra="forbid")

    job_id: uuid.UUID
    scanner_id: str = Field(min_length=1, max_length=100)
    scanner_version: str | None = Field(default=None, max_length=50)
    status: ExecutionStatus
    started_at: datetime
    finished_at: datetime
    findings: list[NormalizedFinding] = Field(default_factory=list)
    summary: SummaryStatistics | None = None
    # Non-sensitive run facts: hosts scanned, templates loaded, exit code...
    metadata: dict[str, Any] = Field(default_factory=dict)
    error: ErrorInfo | None = None
    # Evidence for the run as a whole (raw output artefact, log).
    evidence: list[EvidenceReference] = Field(default_factory=list, max_length=20)
    # Network inventory observations (hosts, ports, services). Separate from
    # findings on purpose: an open port is a fact, not a vulnerability.
    inventory: NetworkInventory | None = None
    # Phase 3 container scans: the verified image identity and its SBOM (bytes excluded from serialisation).
    container_image: ContainerImageOutput | None = None
    synthetic: bool = False

    @field_validator("metadata")
    @classmethod
    def _metadata_safe(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _check_flat_metadata(value)

    @field_validator("started_at", "finished_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> "AdapterResult":
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        if self.status is ExecutionStatus.SUCCEEDED:
            if self.error is not None:
                raise ValueError("a succeeded result cannot carry an error")
        else:
            if self.error is None:
                raise ValueError(f"status {self.status.value} requires error information")
            if self.findings:
                raise ValueError("a failed result must not carry findings")
            if self.container_image is not None:
                raise ValueError("a failed result must not carry an image SBOM")
        if self.synthetic and any(not f.synthetic for f in self.findings):
            raise ValueError("synthetic results may only contain synthetic findings")
        if not self.synthetic and any(f.synthetic for f in self.findings):
            raise ValueError("synthetic findings must be in a synthetic result")
        self.summary = SummaryStatistics.of(self.findings)
        return self

    @property
    def is_clean(self) -> bool:
        """Ran successfully and found nothing."""
        return self.status is ExecutionStatus.SUCCEEDED and not self.findings
