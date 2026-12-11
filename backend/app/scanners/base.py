"""The scanner adapter contract.

An adapter is the only code that knows how to talk to one tool. It is given
an already-authorized `ScanTarget` and a validated profile config and must
return an `AdapterResult`. The split into `validate_config`, `prepare`,
`execute` and `parse` lets the worker:

* validate and prepare *before* claiming resources,
* re-run Day 7 authorization between `prepare` and `execute`,
* store the raw artefact between `execute` and `parse`,
* turn every `AdapterError` into a typed, API-safe result.

Security contract every implementation must honour (see README):
targets only from approved assets; argv execution from an allow-listed
vocabulary (never a shell string, never a user-supplied path or command);
timeouts and output limits from the request; secret redaction before any
text reaches `RawOutput`, `ErrorInfo` or metadata; no persistence from
inside the adapter.
"""
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import AssetType, ScanModule
from app.scanners.errors import AdapterError, AdapterUnavailable, InvalidConfiguration, UnsupportedTarget
from app.scanners.schemas import (
    STATUS_FOR_CATEGORY,
    AdapterResult,
    ErrorInfo,
    ExecutionMode,
    ExecutionRequest,
    NormalizedFinding,
    RawOutput,
    ScanTarget,
)
from app.schemas.scan_profile import validate_profile_config


class AdapterCapabilities(BaseModel):
    """Static description of what an adapter can do. `implemented` is the
    honest flag: a registered-but-planned adapter has it False and its
    `execute` raises AdapterUnavailable."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scanner_id: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9-]*$")
    display_name: str = Field(min_length=1, max_length=150)
    module: ScanModule
    asset_types: frozenset[AssetType]
    execution_mode: ExecutionMode
    implemented: bool = False
    # Results are made up; never allowed behind a production profile.
    synthetic: bool = False
    version_constraint: str | None = Field(default=None, max_length=50)
    description: str | None = Field(default=None, max_length=500)


class ScannerAdapter(ABC):
    """Base class. Subclasses set `capabilities` and implement `execute` and
    `parse`; the rest has safe defaults."""

    capabilities: ClassVar[AdapterCapabilities]

    # ---- 1. configuration --------------------------------------------------
    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        """Return the normalised config or raise InvalidConfiguration. The
        default enforces the module's closed schema; adapters may tighten it."""
        try:
            return validate_profile_config(self.capabilities.module, config)
        except ValueError as exc:
            raise InvalidConfiguration(str(exc)) from None

    # ---- 2. target support --------------------------------------------------
    def check_target(self, target: ScanTarget) -> None:
        """Raise UnsupportedTarget unless this adapter can act on the target."""
        if target.asset_type not in self.capabilities.asset_types:
            raise UnsupportedTarget(
                f"{self.capabilities.scanner_id} does not support asset type "
                f"'{target.asset_type.value}'"
            )

    # ---- 3. request preparation ---------------------------------------------
    def prepare(self, job_id, target: ScanTarget, config: dict[str, Any]) -> ExecutionRequest:
        """Build the execution request. Default: no argv (import/HTTP tools).
        Subprocess adapters override `build_arguments`."""
        config = self.validate_config(config)
        self.check_target(target)
        return ExecutionRequest(
            job_id=job_id,
            scanner_id=self.capabilities.scanner_id,
            module=self.capabilities.module,
            target=target,
            config=config,
            execution_mode=self.capabilities.execution_mode,
            arguments=self.build_arguments(target, config),
            timeout_seconds=int(config.get("max_duration_minutes", 60)) * 60,
            prepared_at=datetime.now(UTC),
        )

    def build_arguments(self, target: ScanTarget, config: dict[str, Any]) -> list[str]:
        """argv tokens for subprocess adapters. Must be drawn from a fixed
        vocabulary plus the validated target string; never from free text."""
        return []

    # ---- 4. execution ---------------------------------------------------------
    @abstractmethod
    def execute(self, request: ExecutionRequest) -> RawOutput:
        """Run the tool and return its bounded raw output. Raises
        ExecutionTimeout, ScannerExecutionFailure, AdapterUnavailable or
        UnsupportedScannerVersion."""

    # ---- 5. parsing -------------------------------------------------------------
    @abstractmethod
    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        """Decode raw output into normalized findings. Raises
        OutputParsingFailure or InvalidScannerOutput."""

    # ---- template ----------------------------------------------------------------
    def run(self, job_id, target: ScanTarget, config: dict[str, Any]) -> AdapterResult:
        """prepare -> execute -> parse, converting every AdapterError into a
        typed result. Programming errors are not swallowed."""
        started = datetime.now(UTC)
        scanner_version: str | None = None
        try:
            request = self.prepare(job_id, target, config)
            raw = self.execute(request)
            scanner_version = raw.scanner_version
            findings = self.parse(raw, request)
            extras = self.result_extras(raw, request)
            return AdapterResult(
                job_id=job_id,
                scanner_id=self.capabilities.scanner_id,
                scanner_version=scanner_version,
                status="succeeded",
                started_at=started,
                finished_at=datetime.now(UTC),
                findings=findings,
                metadata=self.run_metadata(raw, findings),
                synthetic=self.capabilities.synthetic,
                **extras,
            )
        except AdapterError as exc:
            return AdapterResult(
                job_id=job_id,
                scanner_id=self.capabilities.scanner_id,
                scanner_version=scanner_version,
                status=STATUS_FOR_CATEGORY[exc.category],
                started_at=started,
                finished_at=datetime.now(UTC),
                error=ErrorInfo(category=exc.category, detail=exc.detail),
                synthetic=self.capabilities.synthetic,
            )

    def result_extras(self, raw: RawOutput, request: ExecutionRequest) -> dict[str, Any]:
        """Further AdapterResult fields of a successful run (Phase 3: `container_image`). Default: none."""
        return {}

    def run_metadata(self, raw: RawOutput, findings: list[NormalizedFinding]) -> dict[str, Any]:
        """Non-sensitive facts about the run. Override to add tool specifics."""
        return {"output_format": raw.format, "output_truncated": raw.truncated, "finding_count": len(findings)}


class PlannedAdapter(ScannerAdapter):
    """Placeholder for a tool that is registered but not yet integrated.
    Every execution path refuses with AdapterUnavailable."""

    def __init__(self, capabilities: AdapterCapabilities) -> None:
        if capabilities.implemented:
            raise ValueError("PlannedAdapter cannot be marked implemented")
        self.capabilities = capabilities  # type: ignore[misc]

    def execute(self, request: ExecutionRequest) -> RawOutput:
        raise AdapterUnavailable(f"{self.capabilities.scanner_id} is registered but not implemented")

    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        raise AdapterUnavailable(f"{self.capabilities.scanner_id} is registered but not implemented")
