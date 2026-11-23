"""Day 23: offline `openapi-checks` adapter. Pure tests with an injected
document loader — no database, and any socket use fails the test."""
import json
import socket
import uuid

import pytest

from app.models.enums import AssetType, Severity
from app.scanners.api.openapi_checks import RULES, SCANNER_ID, OpenApiChecksAdapter, run_checks
from app.scanners.identity import compute_finding_fingerprint
from app.scanners.registry import registry
from app.scanners.schemas import ScanTarget
from app.scanners.severity import map_severity

TARGET = "https://api.example.com"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted by the offline adapter")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)


def doc(**over):
    d = {"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "servers": [{"url": TARGET}],
         "security": [{"k": []}],
         "paths": {"/items": {"get": {"operationId": "list", "responses": {"200": {"description": "ok"}}}}},
         "components": {"securitySchemes": {"k": {"type": "http", "scheme": "bearer"}}}}
    d.update(over)
    return d


def target(asset_type=AssetType.API, url=TARGET):
    return ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=asset_type, target=url, attributes={})


def adapter(document, version=1):
    content = json.dumps(document)
    return OpenApiChecksAdapter(loader=lambda asset_id: {"version": version, "content_sha256": "0" * 64, "content": content})


def test_registered_as_implemented_import_mode_for_api_assets():
    caps = registry.capabilities(SCANNER_ID)
    assert caps.implemented and caps.execution_mode.value == "import" and caps.asset_types == frozenset({AssetType.API})
    assert registry.get(SCANNER_ID).build_arguments(target(), {}) == []   # nothing is ever executed


def test_clean_document_yields_no_findings_and_offline_metadata():
    r = adapter(doc()).run(uuid.uuid4(), target(), {"max_duration_minutes": 5, "checks": "baseline"})
    assert r.status.value == "succeeded" and r.findings == []
    assert r.metadata["offline"] is True and r.metadata["network_access"] is False and r.metadata["specification_version"] == 1
    assert all(isinstance(v, (str, int, float, bool)) or v is None for v in r.metadata.values())


def test_each_rule_fires_on_its_trigger_with_the_expected_severity():
    d = doc(servers=[{"url": "http://api.example.com"}, {"url": "https://other.example"}], security=None,
            paths={"/login": {"post": {"security": [], "responses": {"200": {"description": "ok"}}}},
                   "/items": {"get": {"operationId": "a", "responses": {"200": {"description": "ok"}}},
                              "delete": {"deprecated": True, "responses": {}}}},
            components={"securitySchemes": {"b": {"type": "http", "scheme": "basic"},
                                            "q": {"type": "apiKey", "in": "query", "name": "key"},
                                            "o": {"type": "oauth2", "flows": {"implicit": {"authorizationUrl": "https://x", "scopes": {}}}}}})
    d["info"]["x-note"] = "[REDACTED]"
    d.pop("security")
    findings = run_checks(d, asset_id=uuid.uuid4(), asset_target=TARGET)
    fired = {f.scanner_finding_id for f in findings}
    assert fired == set(RULES) - {"OAS-NO-SECURITY-SCHEMES"}
    by = {f.scanner_finding_id: f for f in findings}
    assert by["OAS-SERVER-HTTP"].severity is Severity.MEDIUM and by["OAS-SERVER-HTTP"].cwe_id == "CWE-319"
    assert by["OAS-SERVER-ORIGIN-MISMATCH"].severity is Severity.INFORMATIONAL
    assert by["OAS-OP-SECURITY-DISABLED"].location == "/login#POST" and by["OAS-OP-SECURITY-DISABLED"].severity is Severity.LOW
    assert by["OAS-OP-SECURITY-UNDECLARED"].confidence.value == "tentative"
    assert by["OAS-DOC-REDACTED-VALUES"].severity is Severity.MEDIUM and by["OAS-DOC-REDACTED-VALUES"].cwe_id == "CWE-798"
    assert all(f.scanner == SCANNER_ID and f.severity_source == "default" for f in findings)
    # The severity map accepts every label the rules use.
    for _, (title, sev, cwe, rem) in RULES.items():
        assert map_severity(SCANNER_ID, sev)[0] is Severity(sev)


def test_no_security_schemes_rule_and_get_without_security_is_not_flagged_as_disabled():
    d = doc(components={}, security=None, paths={"/x": {"get": {"security": [], "responses": {"200": {}}}}})
    d.pop("security")
    fired = {f.scanner_finding_id for f in run_checks(d, asset_id=uuid.uuid4(), asset_target=TARGET)}
    assert "OAS-NO-SECURITY-SCHEMES" in fired and "OAS-OP-SECURITY-DISABLED" not in fired


def test_wording_never_claims_exploitability():
    d = doc(security=None, paths={"/x": {"delete": {"responses": {"200": {}}}}}); d.pop("security")
    for f in run_checks(d, asset_id=uuid.uuid4(), asset_target=TARGET):
        text = f"{f.title} {f.description}".lower()
        assert "exploit" not in text and "vulnerable" not in text


def test_evidence_is_redacted_and_bounded():
    d = doc(servers=[{"url": "http://api.example.com/?token=abcdefghijklmnop"}])
    f = next(f for f in run_checks(d, asset_id=uuid.uuid4(), asset_target=TARGET) if f.scanner_finding_id == "OAS-SERVER-HTTP")
    assert f.evidence and "abcdefghijklmnop" not in (f.evidence[0].excerpt or "") and len(f.evidence[0].excerpt or "") <= 500
    assert "abcdefghijklmnop" not in (f.description or "")


def test_findings_are_deduplicable_by_fingerprint_across_runs():
    d = doc(security=None, paths={"/x": {"get": {"responses": {"200": {}}}}}); d.pop("security")
    aid = uuid.uuid4()
    a = run_checks(d, asset_id=aid, asset_target=TARGET)
    b = run_checks(d, asset_id=aid, asset_target=TARGET)
    fp = lambda f: compute_finding_fingerprint(scanner=f.scanner, rule_id=f.scanner_finding_id, title=f.title, asset_id=aid, location=f.location, asset_type=AssetType.API, asset_target=TARGET, identity_extra=f.identity_extra)
    assert [fp(f) for f in a] == [fp(f) for f in b]
    assert len({fp(f) for f in a}) == len(a)


def test_no_specification_is_adapter_unavailable_and_nothing_else_happens():
    r = OpenApiChecksAdapter(loader=lambda a: None).run(uuid.uuid4(), target(), {})
    assert r.status.value == "adapter_unavailable" and "import one first" in r.error.detail


def test_wrong_asset_type_and_bad_config_are_refused():
    assert adapter(doc()).run(uuid.uuid4(), target(asset_type=AssetType.WEB_APPLICATION), {}).error.category.value == "unsupported_target"
    r = adapter(doc()).run(uuid.uuid4(), target(), {"checks": "all"})
    assert r.error.category.value == "invalid_configuration"
    r = adapter(doc()).run(uuid.uuid4(), target(), {"extra_args": "-sS"})
    assert r.error.category.value == "invalid_configuration"


def test_corrupt_stored_document_is_a_parsing_failure_not_a_crash():
    bad = OpenApiChecksAdapter(loader=lambda a: {"version": 1, "content_sha256": "0" * 64, "content": "{not json"})
    assert bad.run(uuid.uuid4(), target(), {}).error.category.value == "output_parsing_failure"
    not_oas = OpenApiChecksAdapter(loader=lambda a: {"version": 1, "content_sha256": "0" * 64, "content": json.dumps({"swagger": "2.0"})})
    assert not_oas.run(uuid.uuid4(), target(), {}).error.category.value == "invalid_scanner_output"


def test_external_refs_in_a_stored_document_are_never_followed():
    d = doc(components={"securitySchemes": {"k": {"type": "http", "scheme": "bearer"}}, "schemas": {"X": {"$ref": "https://evil.example/x.json"}}})
    r = adapter(d).run(uuid.uuid4(), target(), {})
    assert r.status.value == "succeeded"   # the no_network fixture guarantees nothing was fetched
