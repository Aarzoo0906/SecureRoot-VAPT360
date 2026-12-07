"""Day 9: adapter contract, registry, normalization, mock adapter."""
import socket
import subprocess
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select

from app.models.enums import AssetType, ScanModule, Severity
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.scanners import (
    AdapterCapabilities,
    AdapterRegistry,
    AdapterResult,
    AdapterUnavailable,
    DuplicateAdapter,
    ErrorCategory,
    ErrorInfo,
    EvidenceReference,
    ExecutionMode,
    ExecutionRequest,
    ExecutionStatus,
    InvalidConfiguration,
    InvalidScannerOutput,
    NormalizedFinding,
    PlannedAdapter,
    RawOutput,
    ScannerAdapter,
    ScanTarget,
    UnknownAdapter,
    UnsupportedTarget,
    compute_finding_fingerprint,
    map_severity,
    registry,
    severity_from_cvss,
)
from app.scanners.errors import safe_detail
from app.scanners.mock import SYNTHETIC_PREFIX, MockAdapter, mock_target
from app.services import scan_profile_service
from app.services.exceptions import ValidationFailed

NOW = datetime.now(UTC)
ASSET = uuid.uuid4()


def finding(**overrides) -> NormalizedFinding:
    base = dict(title="Example", severity=Severity.LOW, asset_id=ASSET, scanner="mock", synthetic=True)
    return NormalizedFinding(**{**base, **overrides})


# --------------------------------------------------------------------------
# Adapter contract
# --------------------------------------------------------------------------
def test_abstract_contract_requires_execute_and_parse():
    class Incomplete(ScannerAdapter):
        capabilities = MockAdapter.capabilities

    with pytest.raises(TypeError):
        Incomplete()  # abstract methods missing


def test_default_config_validation_uses_module_schema():
    planned = registry.get("greenbone-import")  # a planned adapter uses the module schema as-is
    assert planned.validate_config({"port_set": "top-1000"})["port_set"] == "top-1000"
    with pytest.raises(InvalidConfiguration) as exc:
        planned.validate_config({"port_set": "all-plus-udp"})
    assert exc.value.category is ErrorCategory.INVALID_CONFIGURATION
    with pytest.raises(InvalidConfiguration):
        planned.validate_config({"nmap_args": "-sS -A"})
    with pytest.raises(InvalidConfiguration) as exc:
        planned.validate_config({"api_key": "x"})
    assert "credentials" in exc.value.detail


def test_prepare_builds_request_and_rejects_unsupported_target():
    target = ScanTarget(asset_id=ASSET, project_id=uuid.uuid4(), asset_type=AssetType.MOBILE_APPLICATION,
                        target="com.example.app", attributes={"platform": "android"})
    greenbone = registry.get("greenbone-import")
    with pytest.raises(UnsupportedTarget):
        greenbone.prepare(uuid.uuid4(), target, {})
    nmap = registry.get("nmap-discovery")
    with pytest.raises(UnsupportedTarget):
        nmap.prepare(uuid.uuid4(), target, {})
    # The positive prepare() path is covered by tests/test_nmap_adapter.py.


def test_execution_request_rejects_shell_metacharacters_and_secrets():
    base = dict(job_id=uuid.uuid4(), scanner_id="nmap-discovery", module=ScanModule.NETWORK,
                target=mock_target(), config={}, execution_mode=ExecutionMode.SUBPROCESS,
                timeout_seconds=60, prepared_at=NOW)
    assert ExecutionRequest(**base, arguments=["-sT", "--top-ports", "100"]).arguments[1] == "--top-ports"
    for bad in (["10.0.0.1; rm -rf /"], ["$(id)"], ["a|b"], ["x\ny"], [""]):
        with pytest.raises(ValidationError):
            ExecutionRequest(**base, arguments=bad)
    with pytest.raises(ValidationError):
        ExecutionRequest(**{**base, "config": {"password": "x"}})
    with pytest.raises(ValidationError):
        ExecutionRequest(**{**base, "timeout_seconds": 5})
    with pytest.raises(ValidationError):
        ExecutionRequest(**{**base, "prepared_at": datetime(2026, 1, 1)})


def test_planned_adapter_refuses_execution():
    # Every roadmap adapter is implemented since Phase 1; build a planned one directly.
    adapter = PlannedAdapter(AdapterCapabilities(**{**MockAdapter.capabilities.model_dump(), "scanner_id": "future-tool",
                                                    "implemented": False, "synthetic": False}))
    result = adapter.run(uuid.uuid4(), mock_target(), {})
    assert result.status is ExecutionStatus.ADAPTER_UNAVAILABLE
    assert result.error.category is ErrorCategory.ADAPTER_UNAVAILABLE
    assert result.findings == [] and result.summary.total == 0 and result.synthetic is False
    with pytest.raises(ValueError):
        PlannedAdapter(AdapterCapabilities(**{**MockAdapter.capabilities.model_dump(), "synthetic": False}))


def test_result_schema_consistency_rules():
    base = dict(job_id=uuid.uuid4(), scanner_id="mock", started_at=NOW, finished_at=NOW + timedelta(seconds=1))
    ok = AdapterResult(**base, status=ExecutionStatus.SUCCEEDED, findings=[finding()], synthetic=True)
    assert ok.summary.total == 1 and ok.summary.by_severity[Severity.LOW] == 1 and not ok.is_clean
    assert AdapterResult(**base, status=ExecutionStatus.SUCCEEDED).is_clean
    err = ErrorInfo(category=ErrorCategory.EXECUTION_TIMEOUT, detail="took too long")
    with pytest.raises(ValidationError):  # succeeded + error
        AdapterResult(**base, status=ExecutionStatus.SUCCEEDED, error=err)
    with pytest.raises(ValidationError):  # failed without error
        AdapterResult(**base, status=ExecutionStatus.TIMED_OUT)
    with pytest.raises(ValidationError):  # failed with findings
        AdapterResult(**base, status=ExecutionStatus.TIMED_OUT, error=err, findings=[finding()], synthetic=True)
    with pytest.raises(ValidationError):  # synthetic finding in real result
        AdapterResult(**base, status=ExecutionStatus.SUCCEEDED, findings=[finding()])
    with pytest.raises(ValidationError):  # finished before started
        AdapterResult(**{**base, "finished_at": NOW - timedelta(seconds=1)}, status=ExecutionStatus.SUCCEEDED)
    with pytest.raises(ValidationError):  # secret in metadata
        AdapterResult(**base, status=ExecutionStatus.SUCCEEDED, metadata={"aws_secret_key": "x"})
    with pytest.raises(ValidationError):  # naive timestamp
        AdapterResult(**{**base, "started_at": datetime(2026, 1, 1)}, status=ExecutionStatus.SUCCEEDED)


def test_error_details_are_single_line_and_bounded():
    trace = "Traceback (most recent call last):\n  File x\nKeyError: 'secret'"
    assert safe_detail(trace) == "Traceback (most recent call last):"
    assert len(safe_detail("x" * 1000)) == 300
    assert InvalidScannerOutput("  spaced   out \n second").detail == "spaced out"
    with pytest.raises(ValidationError):
        ErrorInfo(category=ErrorCategory.OUTPUT_PARSING_FAILURE, detail="x" * 301)


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------
def test_registry_register_get_and_reject_duplicates():
    reg = AdapterRegistry()
    mock = reg.register(MockAdapter())
    assert reg.get("mock") is mock and "mock" in reg and len(reg) == 1
    with pytest.raises(DuplicateAdapter):
        reg.register(MockAdapter())
    with pytest.raises(UnknownAdapter) as exc:
        reg.get("nmap")
    assert exc.value.scanner_id == "nmap"
    assert not reg.is_registered("nmap") and "nmap" not in reg


def test_default_registry_capabilities():
    caps = {c.scanner_id: c for c in registry.list_capabilities()}
    assert set(caps) == {
        "zap-baseline", "nuclei-api", "openapi-checks", "mobsf-static", "nmap-discovery",
        "greenbone-import", "mock", "syft-image",
    }
    # The four product categories (cloud adapters removed 2026-11-23) plus Phase 3 container scanning, which is
    # only offered while FEATURE_CONTAINER_SCANNING_ENABLED is on (active_scan_modules()).
    assert registry.supported_modules() == {ScanModule.WEB, ScanModule.API, ScanModule.MOBILE, ScanModule.NETWORK,
                                            ScanModule.CONTAINER}
    assert caps["syft-image"].asset_types == {AssetType.CONTAINER_IMAGE} and caps["syft-image"].version_constraint == "1.57.2"
    assert not any(registry.is_registered(s) for s in ("prowler", "kubescape", "private-cloud-import"))
    assert registry.list_capabilities(implemented=False) == []
    assert len(registry.list_capabilities(implemented=True)) == len(caps)
    assert [c.scanner_id for c in registry.list_capabilities(module=ScanModule.API)] == ["nuclei-api", "openapi-checks"]
    assert caps["greenbone-import"].execution_mode is ExecutionMode.IMPORT
    assert caps["nmap-discovery"].asset_types == {AssetType.IP_ADDRESS, AssetType.NETWORK_RANGE, AssetType.DOMAIN, AssetType.HOST}
    assert caps["mock"].synthetic and not caps["nmap-discovery"].synthetic


def test_seeded_profiles_report_unimplemented_adapters(client, admin_headers):
    profiles = client.get("/api/v1/scan-profiles", headers=admin_headers).json()
    assert len(profiles) == 5   # the two cloud seeds were retired on 2026-11-23
    assert all(registry.is_registered(p["scanner_adapter"]) for p in profiles)
    implemented = {p["key"] for p in profiles if p["adapter_implemented"]}
    assert implemented == {"network-discovery", "web-passive", "api-passive", "api-openapi-checks", "mobile-static"}
    assert all(registry.is_implemented(p["scanner_adapter"]) == (p["key"] in implemented) for p in profiles)


def test_profiles_cannot_use_unknown_or_synthetic_adapters(db):
    with pytest.raises(ValidationFailed, match="unknown scanner adapter"):
        scan_profile_service.create_profile(db, key="x", name="x", module=ScanModule.WEB, scanner_adapter="zap")
    with pytest.raises(ValidationFailed, match="synthetic"):
        scan_profile_service.create_profile(db, key="x", name="x", module=ScanModule.WEB, scanner_adapter="mock")
    with pytest.raises(ValidationFailed, match="belongs to module"):
        scan_profile_service.create_profile(db, key="x", name="x", module=ScanModule.WEB, scanner_adapter="nmap-discovery")
    with pytest.raises(ValidationFailed, match="unknown scanner adapter"):   # retired cloud adapter
        scan_profile_service.create_profile(db, key="y", name="y", module=ScanModule.NETWORK, scanner_adapter="prowler")


# --------------------------------------------------------------------------
# Normalization
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "scanner,label,expected",
    [
        ("zap-baseline", "High", Severity.HIGH),
        ("zap-baseline", "3", Severity.HIGH),
        ("zap-baseline", "0", Severity.INFORMATIONAL),
        ("nuclei-api", "critical", Severity.CRITICAL),
        ("nuclei-api", "unknown", Severity.INFORMATIONAL),
        ("mobsf-static", "warning", Severity.MEDIUM),
        ("mobsf-static", "secure", Severity.INFORMATIONAL),
        ("nmap-discovery", "open", Severity.INFORMATIONAL),
        ("greenbone-import", "Log", Severity.INFORMATIONAL),
        ("openapi-checks", "Medium", Severity.MEDIUM),
    ],
)
def test_severity_mapping(scanner, label, expected):
    assert map_severity(scanner, label) == (expected, "scanner")


def test_severity_unknown_labels_and_defaults():
    with pytest.raises(InvalidScannerOutput):
        map_severity("nuclei-api", "catastrophic")
    with pytest.raises(InvalidScannerOutput):
        map_severity("not-a-scanner", "high")
    assert map_severity("openapi-checks", None) == (Severity.INFORMATIONAL, "default")
    assert map_severity("openapi-checks", "  ") == (Severity.INFORMATIONAL, "default")
    with pytest.raises(InvalidScannerOutput):            # retired cloud scanners have no mapping
        map_severity("prowler", "high")


@pytest.mark.parametrize("score,expected", [
    (0.0, Severity.INFORMATIONAL), (0.1, Severity.LOW), (3.9, Severity.LOW), (4.0, Severity.MEDIUM),
    (6.9, Severity.MEDIUM), (7.0, Severity.HIGH), (8.9, Severity.HIGH), (9.0, Severity.CRITICAL), (10.0, Severity.CRITICAL),
])
def test_severity_from_cvss(score, expected):
    assert severity_from_cvss(score) is expected


def test_severity_from_cvss_out_of_range():
    with pytest.raises(InvalidScannerOutput):
        severity_from_cvss(10.1)


def test_finding_minimal_and_optional_fields():
    f = finding()
    assert f.description is None and f.cvss is None and f.cvss_score is None and f.cwe_id is None
    assert f.cve_ids == [] and f.evidence == [] and f.confidence.value == "unknown"
    assert f.severity_source == "scanner"
    assert len(f.fingerprint) == 64


def test_finding_cve_cwe_and_cvss_validation():
    f = finding(cwe_id="cwe-79", cve_ids=["cve-2024-1234", "CVE-2024-1234", "CVE-2021-44228"],
                cvss={"version": "3.1", "base_score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                severity=Severity.CRITICAL, severity_source="cvss")
    assert f.cwe_id == "CWE-79" and f.cve_ids == ["CVE-2024-1234", "CVE-2021-44228"] and f.cvss_score == 9.8
    for bad in ({"cwe_id": "79"}, {"cwe_id": "CWE-"}, {"cve_ids": ["CVE-24-1"]},
                {"cvss": {"version": "3.1", "base_score": 11}}, {"cvss": {"version": "5.0", "base_score": 1}},
                {"cvss": {"version": "3.1", "base_score": 1, "vector": "not a vector!"}},
                {"severity_source": "cvss"}, {"references": ["ftp://x"]}, {"references": ["https://x y"]},
                {"first_seen": NOW, "last_seen": NOW - timedelta(days=1)}, {"first_seen": datetime(2026, 1, 1)},
                {"title": ""}, {"unknown_field": 1}):
        with pytest.raises(ValidationError):
            finding(**bad)


def test_fingerprint_is_deterministic_and_prefers_scanner_id():
    a = finding(scanner_finding_id="10021", location="https://x/a", title="Title v1")
    b = finding(scanner_finding_id="10021", location="https://x/a", title="Title v2 renamed")
    c = finding(scanner_finding_id="10021", location="https://x/b", title="Title v1")
    assert a.fingerprint == b.fingerprint != c.fingerprint
    assert a.fingerprint == compute_finding_fingerprint(
        asset_id=ASSET, scanner="mock", rule_id="10021", title="ignored", location="https://x/a")
    # Without a scanner id the title is the identity (case-insensitive).
    assert finding(title="Open Port").fingerprint == finding(title="open port").fingerprint
    assert finding(title="Open Port").fingerprint != finding(title="Open Port", asset_id=uuid.uuid4()).fingerprint
    explicit = "a" * 64
    assert finding(fingerprint=explicit).fingerprint == explicit
    with pytest.raises(ValidationError):
        finding(fingerprint="short")


def test_evidence_metadata_validation():
    ok = EvidenceReference(kind="response", reference="jobs/123/response-1.txt", sha256="0" * 64, size_bytes=12, excerpt="HTTP/1.1 200")
    assert ok.excerpt == "HTTP/1.1 200"
    for bad in ({"reference": "../etc/passwd"}, {"reference": "/var/log/x"}, {"reference": "C:\\x"},
                {"kind": "video"}, {"sha256": "xyz"}, {"size_bytes": -1}, {"excerpt": "x" * 2001}):
        with pytest.raises(ValidationError):
            EvidenceReference(**{"kind": "log", "reference": "k", **bad})
    with pytest.raises(ValidationError):
        finding(evidence=[{"kind": "log", "reference": "k"}] * 51)


def test_invalid_source_output_is_classified():
    adapter = MockAdapter()
    assert adapter.run(uuid.uuid4(), mock_target(), {"scenario": "parse_failure"}).status is ExecutionStatus.PARSING_FAILED
    assert adapter.run(uuid.uuid4(), mock_target(), {"scenario": "invalid_output"}).status is ExecutionStatus.INVALID_OUTPUT
    request = adapter.prepare(uuid.uuid4(), mock_target(), {})
    with pytest.raises(InvalidScannerOutput):
        adapter.parse(RawOutput(format="json", content='{"results": [{"severity": "low"}]}'), request)
    with pytest.raises(InvalidScannerOutput):
        adapter.parse(RawOutput(format="json", content='[]'), request)
    with pytest.raises(ValidationError):
        RawOutput(format="binary", content="")


# --------------------------------------------------------------------------
# Mock adapter
# --------------------------------------------------------------------------
def test_mock_success_is_deterministic_and_labelled():
    target = mock_target()
    job = uuid.uuid4()
    first = MockAdapter().run(job, target, {"scenario": "success", "finding_count": 5})
    second = MockAdapter().run(uuid.uuid4(), target, {"finding_count": 5})
    assert first.status is ExecutionStatus.SUCCEEDED and first.synthetic and first.scanner_version == "mock-1.0"
    assert first.summary.total == 5
    assert [f.severity for f in first.findings] == [Severity.LOW, Severity.INFORMATIONAL, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert [f.fingerprint for f in first.findings] == [f.fingerprint for f in second.findings]
    assert all(f.synthetic and f.title.startswith(SYNTHETIC_PREFIX) for f in first.findings)
    assert all(f.asset_id == target.asset_id for f in first.findings)
    assert first.findings[1].cvss is None and first.findings[4].cvss_score == 9.8
    assert first.findings[0].evidence[0].reference == f"mock/{job}/0"
    assert first.metadata == {"output_format": "json", "output_truncated": False, "finding_count": 5}
    assert first.model_dump_json()  # serialisable for API use


def test_mock_zero_findings_is_success_not_error():
    result = MockAdapter().run(uuid.uuid4(), mock_target(), {"scenario": "no_findings"})
    assert result.status is ExecutionStatus.SUCCEEDED and result.is_clean and result.error is None


def test_mock_failure_scenarios():
    adapter = MockAdapter()
    failed = adapter.run(uuid.uuid4(), mock_target(), {"scenario": "scanner_failure"})
    assert failed.status is ExecutionStatus.EXECUTION_FAILED and failed.error.category is ErrorCategory.SCANNER_EXECUTION_FAILURE
    assert failed.findings == [] and failed.summary.total == 0
    timed = adapter.run(uuid.uuid4(), mock_target(), {"scenario": "timeout"})
    assert timed.status is ExecutionStatus.TIMED_OUT and "3600s" in timed.error.detail
    bad_cfg = adapter.run(uuid.uuid4(), mock_target(), {"scenario": "explode"})
    assert bad_cfg.status is ExecutionStatus.INVALID_CONFIGURATION
    assert adapter.run(uuid.uuid4(), mock_target(), {"shell": "rm -rf /"}).status is ExecutionStatus.INVALID_CONFIGURATION
    with pytest.raises(InvalidConfiguration):
        adapter.validate_config({"finding_count": 11})


def test_mock_performs_no_subprocess_network_or_dns(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("forbidden side effect")

    for target_obj, name in ((subprocess, "Popen"), (subprocess, "run"), (socket, "socket"),
                             (socket, "getaddrinfo"), (socket, "gethostbyname"), (socket, "create_connection")):
        monkeypatch.setattr(target_obj, name, boom)
    import os
    monkeypatch.setattr(os, "system", boom)
    for scenario in ("success", "no_findings", "scanner_failure", "timeout", "parse_failure", "invalid_output"):
        MockAdapter().run(uuid.uuid4(), mock_target(), {"scenario": scenario, "finding_count": 10})


def test_mock_never_persists_findings(db, asset_a):
    result = MockAdapter().run(uuid.uuid4(), mock_target(asset_id=asset_a.id, project_id=asset_a.project_id), {"finding_count": 10})
    assert result.summary.total == 10
    assert db.scalar(select(func.count()).select_from(Finding)) == 0
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_mock_cannot_back_a_profile_or_job(db, client, admin_headers):
    with pytest.raises(ValidationFailed):
        scan_profile_service.create_profile(db, key="m", name="m", module=ScanModule.WEB, scanner_adapter="mock")
    assert "mock" not in {p["scanner_adapter"] for p in client.get("/api/v1/scan-profiles?include_disabled=true", headers=admin_headers).json()}
