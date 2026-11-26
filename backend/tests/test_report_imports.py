"""Greenbone XML import (VMware posture import removed with the cloud categories, 2026-11-23).

Parser tests use synthetic reports. Endpoint tests run on the guarded test
database: the same authorization/scope gate as scans, address exclusions,
a COMPLETED job with no profile, findings via the central ingestion.
"""
import ipaddress
import uuid

import pytest
from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import AssetType, ScanModule, ScanStatus, Severity
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.scanners.errors import InvalidScannerOutput, OutputParsingFailure, UnsupportedTarget
from app.scanners.imports.greenbone import GreenboneImportAdapter, host_matches
from app.scanners.registry import registry
from app.scanners.schemas import ScanTarget
from app.services import scan_profile_service
from app.services.exceptions import ValidationFailed
from tests.test_scope_address_exclusions import approve, exclude, include, make_asset

API = "/api/v1"
ASSET, PROJECT = uuid.uuid4(), uuid.uuid4()


def result_xml(host="10.20.0.5", port="443/tcp", score="7.5", threat="High", qod="80", oid="1.3.6.1.4.1.25623.1.0.108031",
               hostname="", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", name="TLS weak cipher"):
    return f"""<result id="{uuid.uuid4()}"><name>{name}</name>
      <host>{host}<hostname>{hostname}</hostname></host><port>{port}</port>
      <nvt oid="{oid}"><type>nvt</type><name>{name}</name>
        <severities score="{score}"><severity type="cvss_base_v3"><value>{vector}</value><score>{score}</score></severity></severities>
        <tags>summary=Weak ciphers offered.|insight=RC4 enabled.|solution=Disable RC4.</tags>
        <refs><ref type="cve" id="CVE-2013-2566"/><ref type="url" id="https://example.org/advisory"/><ref type="cwe" id="CWE-326"/></refs>
        <solution type="Mitigation">Disable weak ciphers.</solution></nvt>
      <threat>{threat}</threat><severity>{score}</severity><qod><value>{qod}</value><type>remote_banner</type></qod>
      <description>Cipher RC4-SHA accepted.</description></result>"""


def report(*results: str) -> bytes:
    return (f'<get_reports_response status="200"><report id="r1"><report id="r1"><results>{"".join(results)}'
            f'</results><result_count>{len(results)}</result_count></report></report></get_reports_response>').encode()


def target(asset_type=AssetType.IP_ADDRESS, value="10.20.0.5", attributes=None):
    return ScanTarget(asset_id=ASSET, project_id=PROJECT, asset_type=asset_type, target=value, attributes=attributes or {})



# ------------------------------------------------------------------ greenbone parser
def test_greenbone_maps_cvss_refs_and_location():
    out = GreenboneImportAdapter().parse_import(report(result_xml()), target())
    [f] = out.findings
    assert f.severity is Severity.HIGH and f.severity_source == "cvss" and f.cvss.version == "3.1"
    assert f.location == "10.20.0.5:443/tcp" and f.scanner_finding_id == "1.3.6.1.4.1.25623.1.0.108031"
    assert f.cve_ids == ["CVE-2013-2566"] and f.cwe_id == "CWE-326" and f.references == ["https://example.org/advisory"]
    assert f.remediation == "Disable weak ciphers." and "RC4 enabled." in f.description
    assert out.metadata["imported"] == 1 and out.metadata["results_total"] == 1


def test_greenbone_log_results_and_general_port():
    [f] = GreenboneImportAdapter().parse_import(report(result_xml(score="0.0", threat="Log", port="general/tcp")), target()).findings
    assert f.severity is Severity.INFORMATIONAL and f.severity_source == "scanner" and f.location == "10.20.0.5"


def test_greenbone_drops_other_hosts_excluded_hosts_and_low_qod():
    content = report(result_xml(), result_xml(host="10.20.0.9"), result_xml(host="10.20.0.6"), result_xml(qod="30"))
    out = GreenboneImportAdapter().parse_import(content, target(AssetType.NETWORK_RANGE, "10.20.0.0/24"),
                                                excluded=[ipaddress.ip_network("10.20.0.9/32")])
    m = out.metadata
    assert (m["imported"], m["dropped_excluded_host"], m["dropped_low_qod"]) == (2, 1, 1)
    out = GreenboneImportAdapter().parse_import(report(result_xml(host="10.99.0.1")), target())
    assert out.findings == [] and out.metadata["dropped_other_host"] == 1


def test_greenbone_host_matching_rules():
    assert host_matches(AssetType.DOMAIN, "www.example.com", "93.184.215.9", "WWW.example.com.")
    assert not host_matches(AssetType.DOMAIN, "www.example.com", "93.184.215.9", "evil.example.com")
    assert host_matches(AssetType.NETWORK_RANGE, "10.0.0.0/8", "10.1.2.3", None)
    assert not host_matches(AssetType.IP_ADDRESS, "10.0.0.1", "not-an-ip", None)


@pytest.mark.parametrize("content, error", [
    (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]><report/>', InvalidScannerOutput),   # entities
    (b'<!DOCTYPE report SYSTEM "file:///etc/passwd"><report/>', InvalidScannerOutput),           # external DTD
    (b"<report><results>", OutputParsingFailure),
    (b"<nmaprun/>", InvalidScannerOutput),
])
def test_greenbone_rejects_unsafe_or_foreign_xml(content, error):
    with pytest.raises(error):
        GreenboneImportAdapter().parse_import(content, target())


def test_greenbone_refuses_unsupported_asset_type():
    with pytest.raises(UnsupportedTarget):
        GreenboneImportAdapter().parse_import(report(result_xml()), target(AssetType.MOBILE_APPLICATION, "com.example.app"))


def test_greenbone_skips_invalid_oid():
    out = GreenboneImportAdapter().parse_import(report(result_xml(oid="../../etc")), target())
    assert out.findings == [] and out.metadata["dropped_invalid"] == 1


# ------------------------------------------------------------------ registry / profiles
def test_import_adapters_cannot_back_profiles_or_execute(db):
    for scanner_id, module in (("greenbone-import", ScanModule.NETWORK),):
        with pytest.raises(ValidationFailed):
            scan_profile_service.create_profile(db, key=f"x-{scanner_id}", name="x", module=module,
                                                scanner_adapter=scanner_id, config={})
        result = registry.get(scanner_id).run(uuid.uuid4(), target(), {})
        assert result.status.value in ("adapter_unavailable", "unsupported_target", "invalid_configuration")


# ------------------------------------------------------------------ endpoint
def _post(client, project, asset, kind, body, headers, ctype):
    return client.post(f"{API}/projects/{project.id}/assets/{asset.id}/imports/{kind}", content=body,
                       headers={**headers, "Content-Type": ctype})


@pytest.fixture
def approved_ip(db, project_a, authorization, admin):
    asset = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.20.0.5")
    include(db, authorization, admin, asset)
    approve(db, authorization, admin)
    return asset


def test_greenbone_import_creates_completed_job_and_findings(client, db, project_a, approved_ip, admin_headers):
    r = _post(client, project_a, approved_ip, "greenbone", report(result_xml(), result_xml(host="10.99.0.1")), admin_headers, "application/xml")
    assert r.status_code == 201, r.text
    body = r.json()
    job = db.get(ScanJob, uuid.UUID(body["scan_job"]["id"]))
    assert job.status is ScanStatus.COMPLETED and job.profile_id is None and job.scanner == "greenbone-import"
    assert job.outcome == "partial" and job.config["size_bytes"] > 0 and len(job.config["sha256"]) == 64
    assert body["summary"]["findings_created"] == 1 and body["summary"]["dropped_other_host"] == 1
    assert db.scalar(select(func.count()).select_from(Finding).where(Finding.asset_id == approved_ip.id)) == 1
    events = set(db.scalars(select(AuditEvent.event_type).where(AuditEvent.scan_job_id == job.id)))
    assert {"scan_job.imported", "findings.ingested"} <= events
    # never claimable or rerunnable
    assert client.post(f"{API}/scan-jobs/{job.id}/rerun", headers=admin_headers).status_code == 409
    # importing the same report again updates, not duplicates
    again = _post(client, project_a, approved_ip, "greenbone", report(result_xml()), admin_headers, "application/xml").json()
    assert again["summary"]["findings_created"] == 0 and again["summary"]["findings_updated"] == 1


def test_import_requires_approved_scope(client, db, project_a, authorization, admin, admin_headers):
    asset = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.20.0.5")
    include(db, authorization, admin, asset)                             # never approved
    r = _post(client, project_a, asset, "greenbone", report(result_xml()), admin_headers, "application/xml")
    assert r.status_code == 409 and "not_approved" in r.json()["detail"]
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_import_into_excluded_asset_refused(client, db, project_a, authorization, admin, admin_headers):
    asset = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.20.0.5")
    include(db, authorization, admin, asset)
    exclude(db, authorization, admin, make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.20.0.0/24"))
    approve(db, authorization, admin)
    r = _post(client, project_a, asset, "greenbone", report(result_xml()), admin_headers, "application/xml")
    assert r.status_code == 409 and "target_overlaps_exclusion" in r.json()["detail"]


def test_import_rejects_bad_type_format_and_media(client, db, project_a, approved_ip, admin_headers):
    assert _post(client, project_a, approved_ip, "greenbone", b"{}", admin_headers, "application/json").status_code == 415
    assert _post(client, project_a, approved_ip, "nessus", b"<x/>", admin_headers, "application/xml").status_code == 422
    r = _post(client, project_a, approved_ip, "greenbone", b"<!DOCTYPE x><report/>", admin_headers, "application/xml")
    assert r.status_code == 422 and "DOCTYPE" in r.json()["detail"]
    # VMware import was removed with the cloud categories (2026-11-23).
    assert _post(client, project_a, approved_ip, "vmware", b"{}", admin_headers, "application/json").status_code == 422
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_import_size_cap(client, project_a, approved_ip, admin_headers, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "import_max_bytes", 1024)
    r = _post(client, project_a, approved_ip, "greenbone", report(*[result_xml()] * 5), admin_headers, "application/xml")
    assert r.status_code == 413


def test_non_member_cannot_import(client, db, project_a, approved_ip):
    from app.services import auth_service
    from tests.conftest import STRONG_PASSWORD
    auth_service.register_user(db, organization_id=auth_service.default_organization_id(db), email="outsider@imports.example", full_name="Outsider", password=STRONG_PASSWORD)
    token = client.post(f"{API}/auth/login", json={"email": "outsider@imports.example", "password": STRONG_PASSWORD}).json()["access_token"]
    r = _post(client, project_a, approved_ip, "greenbone", report(result_xml()), {"Authorization": f"Bearer {token}"}, "application/xml")
    assert r.status_code in (403, 404)


# ------------------------------------------------------------------ 2026-11-19 audit fixes (D1, D2)
LAUGHS = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa">'
          '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
          '<report><results><result><name>&c;</name></result></results></report>')


@pytest.mark.parametrize("content", [
    LAUGHS.encode("utf-16"),                                        # UTF-16 with BOM (the D1 bypass)
    LAUGHS.encode("utf-16-le"), LAUGHS.encode("utf-16-be"),          # UTF-16 without BOM
    LAUGHS.encode("utf-32"), LAUGHS.encode("utf-32-le"),             # UTF-32
    b"\xfe\xff" + report(result_xml()),                              # stray UTF-16 BOM on otherwise valid UTF-8
    b"+/v8" + report(result_xml()),                                  # UTF-7 BOM
    b'<?xml version="1.0" encoding="ISO-8859-1"?>' + report(result_xml()),
    b'<?xml version="1.0" encoding="UTF-16"?>' + report(result_xml()),  # lying declaration on UTF-8 bytes
    b'<?xml version="1.0" encoding="utf-7"?>' + report(result_xml()),
    report(result_xml(name="caf\xe9".encode("latin-1").decode("latin-1"))).replace("café".encode(), b"caf\xe9"),  # invalid UTF-8
    b"<report>\x00</report>",                                        # NUL byte
    b"<!-- c --><?xml version='1.0' encoding='utf-16'?>" + report(result_xml()),  # declaration not first
    b"<!DoCtYpE report>" + report(result_xml()),                     # mixed case
    b"<! DOCTYPE report>" + report(result_xml()),                    # whitespace inside markup start
])
def test_greenbone_rejects_non_utf8_and_hidden_doctypes(content):
    with pytest.raises((InvalidScannerOutput, OutputParsingFailure)):
        GreenboneImportAdapter().parse_import(content, target())


def test_greenbone_accepts_utf8_with_bom_and_utf8_declaration():
    for prefix in (b"\xef\xbb\xbf", b'<?xml version="1.0" encoding="UTF-8"?>', b"<?xml version='1.0' encoding='utf8'?>", b""):
        assert len(GreenboneImportAdapter().parse_import(prefix + report(result_xml()), target()).findings) == 1


def test_greenbone_non_ascii_utf8_text_survives():
    out = GreenboneImportAdapter().parse_import(report(result_xml(name="Schwache Verschlüsselung – TLS")), target())
    assert out.findings[0].title == "Schwache Verschlüsselung – TLS"


def test_endpoint_returns_422_not_500_for_hostile_inputs(client, db, project_a, approved_ip, admin_headers):
    r = _post(client, project_a, approved_ip, "greenbone", LAUGHS.encode("utf-16"), admin_headers, "application/xml")
    assert r.status_code == 422 and "UTF-8" in r.json()["detail"]
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_service_safety_net_turns_unexpected_parser_errors_into_422(client, db, project_a, approved_ip, admin_headers, monkeypatch):
    def boom(self, content, target, *, excluded=()):
        raise RecursionError("simulated parser bug")
    monkeypatch.setattr(GreenboneImportAdapter, "parse_import", boom)
    r = _post(client, project_a, approved_ip, "greenbone", report(result_xml()), admin_headers, "application/xml")
    assert r.status_code == 422 and "could not be parsed safely" in r.json()["detail"]
    assert "simulated" not in r.text
