"""Synthetic adapter for exercising the contract.

Everything it returns is made up and labelled as such. It never spawns a
process, opens a socket, resolves a name or touches the database. It must
never sit behind a production profile (`capabilities.synthetic=True`).
"""
import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal

from pydantic import Field, ValidationError

from app.models.enums import AssetType, ScanModule
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import (
    ExecutionTimeout,
    InvalidConfiguration,
    InvalidScannerOutput,
    OutputParsingFailure,
    ScannerExecutionFailure,
)
from app.scanners.schemas import (
    Confidence,
    CvssInfo,
    EvidenceReference,
    ExecutionMode,
    ExecutionRequest,
    NormalizedFinding,
    RawOutput,
    ScanTarget,
)
from app.scanners.severity import map_severity
from app.schemas.scan_profile import WebScanConfig

Scenario = Literal["success", "no_findings", "scanner_failure", "timeout", "parse_failure", "invalid_output"]

SYNTHETIC_PREFIX = "[SYNTHETIC] "
_TITLES = (
    ("Synthetic missing security header", "CWE-693", "low", Confidence.FIRM),
    ("Synthetic verbose server banner", None, "info", Confidence.CONFIRMED),
    ("Synthetic outdated component", "CWE-1104", "medium", Confidence.TENTATIVE),
    ("Synthetic reflected parameter", "CWE-79", "high", Confidence.TENTATIVE),
    ("Synthetic default credential check", "CWE-1392", "critical", Confidence.UNKNOWN),
)


class MockConfig(WebScanConfig):
    """The web module schema plus the synthetic controls. Still closed
    (extra="forbid" is inherited), so nothing else can be smuggled in."""

    scenario: Scenario = "success"
    finding_count: int = Field(default=3, ge=0, le=10)


class MockAdapter(ScannerAdapter):
    capabilities: ClassVar[AdapterCapabilities] = AdapterCapabilities(
        scanner_id="mock",
        display_name="Synthetic mock adapter",
        module=ScanModule.WEB,
        asset_types=frozenset(AssetType),
        execution_mode=ExecutionMode.IMPORT,
        implemented=True,
        synthetic=True,
        description="Deterministic made-up results for contract tests. Never a real scan.",
    )

    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        try:
            return MockConfig.model_validate(config).model_dump()
        except ValidationError as exc:
            first = exc.errors()[0]
            raise InvalidConfiguration(f"invalid mock config: {'.'.join(str(p) for p in first['loc']) or 'config'}: {first['msg']}") from None

    def execute(self, request: ExecutionRequest) -> RawOutput:
        scenario = request.config["scenario"]
        if scenario == "scanner_failure":
            raise ScannerExecutionFailure("synthetic scanner exited with status 2")
        if scenario == "timeout":
            raise ExecutionTimeout(f"synthetic scanner exceeded {request.timeout_seconds}s")
        if scenario == "parse_failure":
            return RawOutput(format="json", content="this is not json {", scanner_version="mock-1.0")
        if scenario == "invalid_output":
            payload = {"synthetic": True, "results": [{"title": "x", "severity": "catastrophic"}]}
            return RawOutput(format="json", content=json.dumps(payload), scanner_version="mock-1.0")

        count = 0 if scenario == "no_findings" else request.config["finding_count"]
        seed = hashlib.sha256(f"{request.target.asset_id}:{request.target.target}".encode()).hexdigest()
        results = []
        for i in range(count):
            title, cwe, label, confidence = _TITLES[i % len(_TITLES)]
            results.append({
                "id": f"MOCK-{int(seed[i * 2:i * 2 + 2], 16):03d}",
                "title": title,
                "severity": label,
                "cwe": cwe,
                "confidence": confidence.value,
                "location": f"{request.target.target}/synthetic/{i}",
                "cvss": {"version": "3.1", "base_score": [3.1, 0.0, 5.3, 6.1, 9.8][i % 5]} if label != "info" else None,
            })
        payload = {"synthetic": True, "scanner": "mock", "results": results}
        return RawOutput(
            format="json", content=json.dumps(payload), scanner_version="mock-1.0",
            produced_at=datetime.now(UTC),
        )

    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        try:
            payload = json.loads(raw.content)
        except json.JSONDecodeError as exc:
            raise OutputParsingFailure(f"mock output is not valid JSON at position {exc.pos}") from None
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise InvalidScannerOutput("mock output lacks a 'results' list")

        now = datetime.now(UTC)
        findings: list[NormalizedFinding] = []
        for index, item in enumerate(payload["results"]):
            if not isinstance(item, dict) or "title" not in item:
                raise InvalidScannerOutput(f"mock result #{index} lacks a title")
            severity, source = map_severity("mock", item.get("severity"))
            cvss = item.get("cvss")
            findings.append(NormalizedFinding(
                title=SYNTHETIC_PREFIX + str(item["title"]),
                description=SYNTHETIC_PREFIX + "Deterministic test finding; no real vulnerability.",
                severity=severity,
                severity_source=source,
                scanner_severity=str(item["severity"])[:32] if item.get("severity") not in (None, "") else None,
                confidence=Confidence(item.get("confidence", "unknown")),
                asset_id=request.target.asset_id,
                location=item.get("location"),
                scanner="mock",
                scanner_finding_id=item.get("id"),
                cwe_id=item.get("cwe"),
                cvss=CvssInfo(**cvss) if cvss else None,
                remediation=SYNTHETIC_PREFIX + "No action required.",
                evidence=[EvidenceReference(kind="excerpt", reference=f"mock/{request.job_id}/{index}", excerpt=SYNTHETIC_PREFIX + "example")],
                first_seen=now,
                last_seen=now,
                raw_reference=f"results[{index}]",
                synthetic=True,
            ))
        return findings


def mock_target(asset_id: uuid.UUID | None = None, project_id: uuid.UUID | None = None) -> ScanTarget:
    """A synthetic target that resolves to nothing (RFC 2606 reserved name)."""
    return ScanTarget(
        asset_id=asset_id or uuid.uuid4(),
        project_id=project_id or uuid.uuid4(),
        asset_type=AssetType.DOMAIN,
        target="synthetic.invalid",
    )


__all__ = ["MockAdapter", "MockConfig", "mock_target", "SYNTHETIC_PREFIX"]
