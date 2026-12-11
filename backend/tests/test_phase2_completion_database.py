"""Phase 2 completion on PostgreSQL (migration b6d8f0a2c4e6): Finding Management integration, contextual risk and
prioritisation in SQL, KEV/EPSS and calculated CVSS, VEX status in the list, pair-specific stale decisions, asynchronous
VEX import, withdrawn re-import, asset risk context, RLS and authorisation.

Runs only against an approved, identity-verified DISPOSABLE test database (tests/db_guard.py and the guarded runner);
every test runs in the conftest transaction and is rolled back, except the explicitly cleaned-up concurrency test.
"""
from __future__ import annotations

import threading
import uuid
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.routes import auth as auth_routes
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.asset import Asset
from app.models.enums import FindingStatus, ScanModule, ScanStatus
from app.models.finding import Finding
from app.models.sbom_finding_link import SbomFindingLink
from app.models.sbom_vex import VexDecision, VexDocument
from app.models.scan_job import ScanJob
from app.models.vulnerability import VulnAlias, VulnEpssScore, VulnKevEntry, VulnSeverity, VulnSourceRecord, VulnSyncRun
from app.modules import mount_enabled_modules
from app.modules.sbom.catalogue import exploit
from app.modules.sbom_vex import executor as vex_executor_module
from app.modules.sbom_vex import repository as vex_repo
from app.modules.sbom_vex.reconciliation import reconcile
from app.modules.sbom_vulnerabilities import finding_link as fl
from app.modules.sbom_vulnerabilities import prioritisation as prio
from app.modules.sbom_vulnerabilities import repository as vuln_repo
from app.modules.sbom_vulnerabilities.risk import assess
from app.services import asset_service
from tests.conftest import _login
from tests.sbom_parser_support import as_json, cyclonedx
from tests.test_finding_models import make_finding, make_job
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole
from tests.test_sbom_vex_database import InlineImportExecutor, openvex, st
from tests.test_sbom_vuln_database import _analysis, _match, _record, _result

API = "/api/v1/sbom"
V = f"{API}/vex"
CVE1, CVE2, CVE3 = "CVE-2099-0101", "CVE-2099-0102", "CVE-2099-0103"
GHSA1, GHSA2 = "GHSA-cfgh-2345-jmpq", "GHSA-2345-6789-cfgh"
LODASH, LEFTPAD, NOASSET = "pkg:npm/p2c-lodash@4.17.20", "pkg:npm/p2c-left-pad@1.3.0", "pkg:npm/p2c-orphan@2.0.0"
V31_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"            # 9.8


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    rate_limit.limiter.reset()


@pytest.fixture(autouse=True)
def _vex_on(monkeypatch):
    """The modules are mounted with every flag on (below); vex_enabled() must agree."""
    monkeypatch.setattr(fl, "vex_enabled", lambda: True)


@pytest.fixture(autouse=True)
def _inline_imports(db, monkeypatch):
    ex = InlineImportExecutor(db)
    monkeypatch.setattr(vex_executor_module, "executor", ex)
    return ex


@pytest.fixture
def api(db):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    router.include_router(auth_routes.router)
    mount_enabled_modules(router, get_settings().model_copy(update={
        "feature_sbom_enabled": True, "feature_sbom_vulnerabilities_enabled": True, "feature_sbom_vex_enabled": True}))
    app.include_router(router)

    def _db():
        yield db

    app.dependency_overrides[get_db] = _db
    with TestClient(app) as c:
        yield c


@pytest.fixture
def people(db, api, admin, analyst, viewer, project_a, project_b):
    return {name: _login(api, user.email) for name, user in (("admin", admin), ("analyst", analyst), ("viewer", viewer))}


def _sbom(api, headers, project, components, asset=None):
    body = as_json(cyclonedx(serialNumber=f"urn:uuid:{uuid.uuid4()}", components=[
        {"type": "library", "bom-ref": f"c{i}", "name": n, "version": v, "purl": p} for i, (n, v, p) in enumerate(components)],
        dependencies=[]))
    params = {"project_id": str(project.id)} | ({"asset_id": str(asset.id)} if asset else {})
    r = api.post(f"{API}/documents", params=params, content=body, headers=headers)
    assert r.status_code == 201, r.text


def _key(db, project, purl):
    return db.execute(text("SELECT identity_key FROM sbom_components WHERE project_id = :p AND purl = :u LIMIT 1"),
                      {"p": project.id, "u": purl}).scalar_one()


def _vuln(db, source_id, canonical, *, source="osv", vector=None, base=None, calc=None, cvss_version="3.1"):
    rec = _record(db, source=source, source_id=source_id)
    rec.canonical_id = canonical
    if source == "osv":
        db.add(VulnAlias(record_id=rec.id, alias=canonical, alias_type="cve"))
    if vector or base is not None:
        db.add(VulnSeverity(record_id=rec.id, ordinal=0, kind="cvss", cvss_version=cvss_version, vector=vector, base_score=base,
                            calculated_base_score=calc, calculation_code="calculated" if calc is not None else None))
    db.flush()
    return rec


@pytest.fixture
def world(db, api, people, project_a, asset_a):
    """Project A: an SBOM linked to asset_a with lodash and left-pad, a second SBOM without an asset holding an orphan
    component; catalogue records; one completed analysis with a confirmed and two probable matches."""
    _sbom(api, people["admin"], project_a, [("p2c-lodash", "4.17.20", LODASH), ("p2c-left-pad", "1.3.0", LEFTPAD)], asset=asset_a)
    _sbom(api, people["admin"], project_a, [("p2c-orphan", "2.0.0", NOASSET)])
    keys = {p: _key(db, project_a, p) for p in (LODASH, LEFTPAD, NOASSET)}
    r1 = _vuln(db, GHSA1, CVE1, vector=V31_CRIT, calc=9.8)                 # OSV: vector only -> calculated 9.8
    r2 = _vuln(db, GHSA2, CVE2)                                           # no severity at all
    r3 = _vuln(db, CVE3, CVE3, source="nvd", base=5.0, vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L")
    analysis = _analysis(db, project_a)
    for k in keys.values():
        db.add(_result(analysis, k))
    db.flush()
    db.add_all([_match(analysis, keys[LODASH], r1, evaluated_version="4.17.20", fixed_versions=["4.17.21"]),
                _match(analysis, keys[LEFTPAD], r2, match_class="probable", evaluated_version="1.3.0"),
                _match(analysis, keys[LODASH], r3, match_class="probable", source="nvd"),
                _match(analysis, keys[NOASSET], r1, evaluated_version="2.0.0")])
    db.commit()
    return {"keys": keys, "analysis": analysis, "records": (r1, r2, r3)}


def promote(api, headers, project, vuln, key, **body):
    return api.post(f"{API}/vulnerabilities/{vuln}/promote", params={"project_id": str(project.id)},
                    json={"identity_key": key} | body, headers=headers)


def audits(db, project, prefix):
    return [r[0] for r in db.execute(text("SELECT event_type FROM audit_events WHERE project_id = :p AND event_type LIKE :e "
                                          "ORDER BY occurred_at, id"), {"p": project.id, "e": prefix + "%"})]


# ---------------------------------------------------------------- C: Finding Management integration

def test_confirmed_promotion_uses_finding_management_and_is_idempotent(db, api, people, project_a, asset_a, world):
    key = world["keys"][LODASH]
    r = promote(api, people["analyst"], project_a, CVE1, key)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["created"] is True and body["link"]["link_kind"] == "promoted" and body["link"]["match_class"] == "confirmed"
    finding = db.get(Finding, uuid.UUID(body["link"]["finding_id"]))
    db.refresh(finding)
    # an ordinary finding: existing lifecycle, history and identity
    assert (finding.scanner, finding.scanner_reference, finding.status) == ("sbom-analysis", CVE1, FindingStatus.OPEN)
    assert finding.asset_id == asset_a.id and finding.project_id == project_a.id and CVE1 in finding.cve_ids
    assert finding.severity.value == "critical" and finding.severity_source == "cvss" and float(finding.cvss_score) == 9.8
    assert finding.remediation and "4.17.21" in finding.remediation
    job = db.get(ScanJob, finding.first_scan_job_id)
    assert (job.module, job.status, job.profile_id, job.scanner) == (ScanModule.SBOM, ScanStatus.COMPLETED, None, "sbom-analysis")
    assert [c.to_status for c in finding.status_changes] == [FindingStatus.OPEN]
    assert audits(db, project_a, "sbom.finding_") == ["sbom.finding_promoted"]
    # repeated request: same link, same finding, nothing new
    again = promote(api, people["analyst"], project_a, CVE1, key)
    assert again.status_code == 200 and again.json()["created"] is False and again.json()["link"]["id"] == body["link"]["id"]
    assert db.execute(select(Finding).where(Finding.project_id == project_a.id)).scalars().all() == [finding]
    assert db.scalar(text("SELECT count(*) FROM scan_jobs WHERE project_id = :p AND module = 'sbom'"), {"p": project_a.id}) == 1
    assert audits(db, project_a, "sbom.finding_") == ["sbom.finding_promoted"]


BSDUTILS = "pkg:deb/debian/bsdutils@1:2.38.1-5%2Bdeb12u3?arch=amd64&distro=debian-12&upstream=util-linux%402.38.1-5%2Bdeb12u3"


def test_a_debian_source_version_match_is_promoted_with_the_binary_identity_in_the_title(db, api, people, project_a, asset_a):
    """D-07: a Debian binary evaluated at its source package version. The finding title names the installed binary
    package and version; the evidence records the source version used; the fingerprint is the documented one (rule id,
    location, identity key; no version) and a repeated promotion or re-analysis does not duplicate the finding."""
    _sbom(api, people["admin"], project_a, [("bsdutils", "1:2.38.1-5+deb12u3", BSDUTILS)], asset=asset_a)
    key = _key(db, project_a, BSDUTILS)
    rec = _vuln(db, "DEBIAN-CVE-2099-0401", "CVE-2099-0401")
    note = "evaluated at source package util-linux 2.38.1-5+deb12u3 (binary bsdutils 1:2.38.1-5+deb12u3)"
    finding_ids = []
    for _ in range(2):                                                       # a second analysis: same link and finding
        analysis = _analysis(db, project_a)
        db.add(_result(analysis, key, ecosystem="deb", package_name="bsdutils", purl=BSDUTILS,
                       evaluated_version="1:2.38.1-5+deb12u3"))
        db.flush()
        db.add(_match(analysis, key, rec, evaluated_version="2.38.1-5+deb12u3", fixed_versions=["2.38.1-5+deb12u4"],
                      evidence={"evaluated_version": "2.38.1-5+deb12u3", "notes": [note]}))
        db.commit()
        # P1-6 (2026-12-11): the fixture record carries no CVSS data, so promotion needs the analyst's explicit
        # confirmation and a reason (severity_undetermined). This test is about the D-07 title/identity, not severity.
        r = promote(api, people["analyst"], project_a, "CVE-2099-0401", key, confirm_uncertain=True,
                    reason="Severity reviewed manually: no CVSS data in the catalogue record")
        assert r.status_code in (200, 201), r.text
        finding_ids.append(r.json()["link"]["finding_id"])
        assert r.json()["link"]["component_version"] == "1:2.38.1-5+deb12u3"
        m = api.get(f"{API}/components/{key}/vulnerabilities", params={"project_id": str(project_a.id)},
                    headers=people["analyst"]).json()["matches"]
        assert [(x["evaluated_version"], x["component_version"]) for x in m] == [("2.38.1-5+deb12u3", "1:2.38.1-5+deb12u3")]
    assert finding_ids[0] == finding_ids[1]
    finding = db.get(Finding, uuid.UUID(finding_ids[0]))
    db.refresh(finding)
    assert finding.title == "CVE-2099-0401 in bsdutils 1:2.38.1-5+deb12u3"           # binary name and installed version
    excerpts = db.scalars(text("SELECT evidence_excerpt FROM finding_occurrences WHERE finding_id = :f"), {"f": finding.id}).all()
    assert len(excerpts) == 1 and all(   # the repeat returns the existing link; no new occurrence
           "bsdutils 1:2.38.1-5+deb12u3 matched" in e for e in excerpts)
    assert all("Evaluated at version 2.38.1-5+deb12u3" in e and "source package util-linux" in e for e in excerpts)
    from app.scanners.identity import compute_finding_fingerprint
    expected = compute_finding_fingerprint(asset_id=asset_a.id, scanner="sbom-analysis", rule_id="CVE-2099-0401",
                                           title="any title", location=BSDUTILS, identity_extra=key,
                                           asset_type=asset_a.asset_type, asset_target=asset_a.target)
    assert finding.fingerprint == expected                                   # the title is not part of the identity
    assert db.scalar(text("SELECT count(*) FROM findings WHERE project_id = :p AND cve_ids @> CAST(:c AS jsonb)"),
                     {"p": project_a.id, "c": '["CVE-2099-0401"]'}) == 1


def test_the_same_component_under_an_alias_is_not_promoted_twice(db, api, people, project_a, world):
    key = world["keys"][LODASH]
    assert promote(api, people["analyst"], project_a, CVE1, key).status_code == 201
    # a link exists under the GHSA alias id of the same vulnerability -> the CVE promotion returns it
    link = db.scalar(select(SbomFindingLink).where(SbomFindingLink.identity_key == key))
    link.canonical_id = GHSA1
    db.commit()
    again = promote(api, people["analyst"], project_a, CVE1, key)
    assert again.status_code == 200 and again.json()["created"] is False and again.json()["link"]["canonical_id"] == GHSA1


def test_linking_is_alias_aware_like_promotion(db, api, people, project_a, asset_a, world):
    """D-04: a pair already linked under an alias id (GHSA) is not linked a second time under the CVE id; before the
    fix only the exact-canonical-id unique constraint was checked and a second link was created."""
    key = world["keys"][LODASH]
    assert promote(api, people["analyst"], project_a, CVE1, key).status_code == 201
    link = db.scalar(select(SbomFindingLink).where(SbomFindingLink.identity_key == key))
    link.canonical_id = GHSA1                                                  # the existing link uses the alias id
    db.commit()
    other = make_finding(db, asset_a, make_job(db, asset_a, scanner="nuclei-api"), rule="lodash-cve", cve_ids=[CVE1])
    r = api.post(f"{API}/vulnerabilities/{CVE1}/links", params={"project_id": str(project_a.id)},
                 json={"identity_key": key, "finding_id": str(other.id)}, headers=people["analyst"])
    assert r.status_code == 409 and r.json()["detail"] == "already_linked"
    assert db.scalar(text("SELECT count(*) FROM sbom_finding_links WHERE project_id = :p AND identity_key = :k"),
                     {"p": project_a.id, "k": key}) == 1


def test_uncertain_matches_need_explicit_confirmation_and_a_reason(db, api, people, project_a, world):
    key = world["keys"][LEFTPAD]
    r = promote(api, people["analyst"], project_a, CVE2, key)
    assert r.status_code == 422 and r.json()["detail"] == {"code": "match_not_confirmed", "match_class": "probable"}
    assert promote(api, people["analyst"], project_a, CVE2, key, confirm_uncertain=True).json()["detail"] == "reason_required"
    assert promote(api, people["analyst"], project_a, CVE2, key, confirm_uncertain=True, reason="short").json()["detail"] == "reason_too_short"
    ok = promote(api, people["analyst"], project_a, CVE2, key, confirm_uncertain=True, reason="Verified the vulnerable function is bundled")
    assert ok.status_code == 201 and ok.json()["link"]["match_class"] == "probable" and "bundled" in ok.json()["link"]["reason"]
    finding = db.get(Finding, uuid.UUID(ok.json()["link"]["finding_id"]))
    db.refresh(finding)
    # no CVSS at all -> MEDIUM with severity_source 'default' (never low), confidence tentative
    assert (finding.severity.value, finding.severity_source, finding.confidence.value) == ("medium", "default", "tentative")


def test_promotion_needs_an_asset_of_the_project(db, api, people, project_a, asset_a, asset_b, world):
    orphan = world["keys"][NOASSET]
    assert promote(api, people["analyst"], project_a, CVE1, orphan).json()["detail"] == "asset_required"
    assert promote(api, people["analyst"], project_a, CVE1, orphan, asset_id=str(asset_b.id)).status_code == 404   # other project
    ok = promote(api, people["analyst"], project_a, CVE1, orphan, asset_id=str(asset_a.id))
    assert ok.status_code == 201 and ok.json()["link"]["asset_id"] == str(asset_a.id)
    assert promote(api, people["analyst"], project_a, "CVE-2099-9999", orphan).status_code == 404               # no such pair


def test_an_existing_scanner_finding_is_linked_not_duplicated(db, api, people, project_a, asset_a, world):
    job = make_job(db, asset_a, scanner="nuclei-api")
    existing = make_finding(db, asset_a, job, rule="lodash-cve", cve_ids=[CVE1])
    key = world["keys"][LODASH]
    r = promote(api, people["analyst"], project_a, CVE1, key)
    assert r.status_code == 409 and r.json()["detail"] == {"code": "related_finding_exists", "findings": [str(existing.id)]}
    eligibility = api.get(f"{API}/vulnerabilities/{CVE1}/promotion", params={"project_id": str(project_a.id), "identity_key": key},
                          headers=people["viewer"]).json()
    assert [f["id"] for f in eligibility["related_findings"]] == [str(existing.id)] and eligibility["promotable"] is True
    linked = api.post(f"{API}/vulnerabilities/{CVE1}/links", params={"project_id": str(project_a.id)},
                      json={"identity_key": key, "finding_id": str(existing.id), "reason": "same issue reported by nuclei"},
                      headers=people["analyst"])
    assert linked.status_code == 201 and linked.json()["link_kind"] == "linked"
    db.refresh(existing)
    assert existing.title == "Missing Anti-clickjacking Header" and existing.status == FindingStatus.OPEN   # untouched
    # now the pair is linked on that asset: promotion returns the link, no new finding
    again = promote(api, people["analyst"], project_a, CVE1, key)
    assert again.status_code == 200 and again.json()["link"]["id"] == linked.json()["id"]
    assert db.scalar(text("SELECT count(*) FROM findings WHERE project_id = :p"), {"p": project_a.id}) == 1
    # a manual link can be removed (audited); a promoted one cannot
    assert api.delete(f"{API}/finding-links/{linked.json()['id']}", params={"project_id": str(project_a.id)},
                      headers=people["analyst"]).status_code == 204
    assert audits(db, project_a, "sbom.finding_") == ["sbom.finding_linked", "sbom.finding_unlinked"]
    forced = promote(api, people["analyst"], project_a, CVE1, key, allow_related=True)
    assert forced.status_code == 201
    assert api.delete(f"{API}/finding-links/{forced.json()['link']['id']}", params={"project_id": str(project_a.id)},
                      headers=people["analyst"]).json()["detail"] == "promoted_link_is_permanent"


def test_imported_not_affected_never_blocks_or_changes_a_finding_but_an_analyst_decision_is_suggested(db, api, people, project_a,
                                                                                                    world):
    key = world["keys"][LODASH]
    p = {"project_id": str(project_a.id)}
    r = api.post(f"{V}/documents", params=p | {"file_name": "vex.json"}, content=openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/p2c"),
                 headers=people["analyst"] | {"content-type": "application/json"})
    assert r.status_code == 202
    promoted = promote(api, people["analyst"], project_a, CVE1, key)
    assert promoted.status_code == 201                                     # an imported "not_affected" does not block
    finding_id = promoted.json()["link"]["finding_id"]
    links = api.get(f"{API}/findings/{finding_id}/sbom-links", headers=people["viewer"]).json()
    assert links["items"][0]["vex"]["effective_source"] == "none" and links["items"][0]["suggestion"] is None
    # an analyst accepts the statement -> effective not_affected; the finding is NOT changed, a transition is suggested
    stmt = api.get(f"{V}/statements", params=p, headers=people["viewer"]).json()["items"][0]
    d = api.post(f"{V}/decisions", params=p, json={"canonical_id": CVE1, "identity_key": key, "status": "not_affected",
                                                   "justification": "vulnerable_code_not_present", "statement_id": stmt["id"],
                                                   "statement_verdict": "accepted"}, headers=people["analyst"])
    assert d.status_code == 201, d.text
    finding = db.get(Finding, uuid.UUID(finding_id))
    db.refresh(finding)
    assert finding.status == FindingStatus.OPEN
    item = api.get(f"{API}/findings/{finding_id}/sbom-links", headers=people["viewer"]).json()["items"][0]
    assert item["vex"]["effective_status"] == "not_affected" and item["suggestion"]["to_status"] == "false_positive"
    assert d.json()["id"] in item["suggestion"]["reason"]
    # and a further promotion of that pair (e.g. on another asset) is refused while the decision stands
    assert promote(api, people["analyst"], project_a, CVE1, key).status_code == 200          # same asset: existing link
    eligibility = api.get(f"{API}/vulnerabilities/{CVE1}/promotion", params=p | {"identity_key": key}, headers=people["viewer"]).json()
    assert eligibility["blocked_by_vex"] is True and eligibility["promotable"] is False


def test_roles_and_tenants(db, api, people, project_a, world, tenant_b):
    key = world["keys"][LODASH]
    assert promote(api, people["viewer"], project_a, CVE1, key).status_code == 403
    finding_id = promote(api, people["analyst"], project_a, CVE1, key).json()["link"]["finding_id"]
    from app.models.enums import UserRole
    other = _login(api, tenant_b["users"][UserRole.ADMIN].email)             # an admin of ANOTHER organisation
    assert promote(api, other, project_a, CVE1, key).status_code == 404
    assert api.get(f"{API}/findings/{finding_id}/sbom-links", headers=other).status_code == 404
    assert api.get(f"{API}/vulnerabilities/{CVE1}/promotion", params={"project_id": str(project_a.id), "identity_key": key},
                   headers=other).status_code == 404
    org_b = tenant_b["project"].organization_id
    with AsRole(db, org=org_b) as b:                                       # RLS: another organisation sees nothing
        assert b.scalar("SELECT count(*) FROM sbom_finding_links") == 0
    with AsRole(db, org=project_a.organization_id) as a:
        assert a.scalar("SELECT count(*) FROM sbom_finding_links") == 1
        with pytest.raises(Exception):                                    # WITH CHECK: no row for another organisation
            a.db.execute(text("INSERT INTO sbom_finding_links (organization_id, project_id, finding_id, asset_id, canonical_id, "
                              "identity_key, link_kind) SELECT :o, project_id, finding_id, asset_id, 'CVE-2099-0999', identity_key, "
                              "'linked' FROM sbom_finding_links LIMIT 1"), {"o": org_b})
    with AsRole(db, role="vapt360_worker", scope="worker") as w:
        with pytest.raises(Exception):
            w.scalar("SELECT count(*) FROM sbom_finding_links")


def test_the_unique_pair_per_asset_is_enforced_by_the_database(db, api, people, project_a, world):
    promote(api, people["analyst"], project_a, CVE1, world["keys"][LODASH])
    link = db.scalar(select(SbomFindingLink))
    with pytest.raises(IntegrityError):
        with db.begin_nested():
            db.add(SbomFindingLink(organization_id=link.organization_id, project_id=link.project_id, finding_id=link.finding_id,
                                   asset_id=link.asset_id, canonical_id=link.canonical_id, identity_key=link.identity_key,
                                   link_kind="linked"))
            db.flush()


RACE_ENV = "VAPT360_RUN_COMMITTED_RACE"


@pytest.mark.skipif(__import__("os").environ.get(RACE_ENV) != "1",
                    reason=f"opt-in ({RACE_ENV}=1): commits rows that cannot be removed (audit events are immutable); "
                           "run only on a disposable database that is dropped afterwards")
def test_two_concurrent_promotions_of_the_same_pair_create_one_finding(test_engine):
    """A REAL race: committed seed, two independent connections, two threads released together. lock_project
    serialises them; the second sees the first link and returns it (created = false); exactly one finding and link."""
    from app.models.client import Client
    from app.models.enums import AssetType, UserRole
    from app.models.project import Project
    from app.models.user import User
    from app.services import auth_service
    tag = uuid.uuid4().hex[:10]
    key = format(uuid.uuid4().int, "064x")[:64]
    seed = Session(test_engine, expire_on_commit=False)
    org = auth_service.default_organization_id(seed)
    user = User(email=f"race-{tag}@example.com", full_name="Race", password_hash="x" * 60, role=UserRole.ANALYST,
                organization_id=org)
    client_row = Client(name=f"race client {tag}", organization_id=org)
    seed.add_all([user, client_row])
    seed.flush()
    project = Project(client_id=client_row.id, organization_id=org, name=f"race project {tag}")
    seed.add(project)
    seed.flush()
    asset = Asset(project_id=project.id, name=f"race-{tag}", asset_type=AssetType.DOMAIN, target=f"race-{tag}.example.com")
    record = _record(seed, source_id=f"GHSA-{tag[:4]}-{tag[4:8]}-rrrr".lower())
    seed.add(asset)
    seed.flush()
    analysis = _analysis(seed, project)
    seed.add(_result(analysis, key))
    seed.flush()
    seed.add(_match(analysis, key, record, evaluated_version="1.0.0"))
    seed.commit()
    results, barrier = [], threading.Barrier(2)

    def worker():
        s = Session(test_engine, expire_on_commit=False)
        try:
            barrier.wait(timeout=30)
            link, finding, created = fl.promote(s, s.get(User, user.id), s.get(Project, project.id),
                                                canonical_id=record.canonical_id, identity_key=key, asset_id=asset.id)
            s.commit()
            results.append((created, link.id, finding.id))
        except Exception as exc:                                          # noqa: BLE001 - reported by the assertion
            s.rollback()
            results.append(exc)
        finally:
            s.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert all(not isinstance(r, Exception) for r in results), results
    assert sorted(r[0] for r in results) == [False, True]
    assert len({r[1] for r in results}) == 1 and len({r[2] for r in results}) == 1
    with test_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM findings WHERE project_id = :p"), {"p": project.id}).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM sbom_finding_links WHERE project_id = :p"), {"p": project.id}).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM scan_jobs WHERE project_id = :p"), {"p": project.id}).scalar() == 1


# ---------------------------------------------------------------- A/B/D: risk, prioritisation, VEX status in the list

def _list(api, headers, project, **params):
    r = api.get(f"{API}/vulnerabilities", params={"project_id": str(project.id)} | params, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_sql_risk_agrees_with_the_python_model_pair_by_pair(db, api, people, project_a, asset_a, world):
    asset_service.update_asset(db, asset_a.id, asset_service.AssetUpdate(criticality="critical", exposure="internet_facing"))
    db.add(VulnKevEntry(cve_id=CVE3, date_added=date(2026, 1, 1)))
    db.add(VulnEpssScore(cve_id=CVE2, epss=0.2, percentile=0.9, score_date=date(2026, 12, 1)))
    db.commit()
    analysis = world["analysis"]
    rows = prio.pair_rows(db, analysis, vex=True)
    kev_ok, epss_ok = prio.exploit_data_available(db)
    assert len(rows) == 4 and (kev_ok, epss_ok) == (True, True)
    for row in rows:
        result = assess(prio.inputs_from_row(row, kev_available=kev_ok, epss_available=epss_ok))
        assert (row["risk_level"], row["sort_value"], row["complete"]) == (result.level, result.sort_value, result.complete), row
        assert (row["raw"] if row["complete"] else None) == result.score
    by_key = {(r["canonical_id"], r["identity_key"]): r for r in rows}
    lodash = by_key[(CVE1, world["keys"][LODASH])]
    assert (lodash["sev_origin"], float(lodash["sev_score"]), lodash["risk_level"], lodash["complete"]) == ("calculated", 9.8, "critical", True)
    orphan = by_key[(CVE1, world["keys"][NOASSET])]
    assert orphan["crit_unknown"] and not orphan["complete"]              # its SBOM has no asset: unknown, never assumed
    assert by_key[(CVE2, world["keys"][LEFTPAD])]["risk_level"] == "undetermined"
    assert by_key[(CVE3, world["keys"][LODASH])]["kev"] is True


def test_list_ranks_filters_and_reports_vex_status(db, api, people, project_a, asset_a, world):
    db.add(VulnKevEntry(cve_id=CVE3, date_added=date(2026, 1, 1)))
    db.commit()
    body = _list(api, people["viewer"], project_a, sort="risk")
    ids = [i["canonical_id"] for i in body["items"]]
    assert ids == [CVE1, CVE3, CVE2]                                       # critical (calc 9.8), high (KEV), undetermined
    first = body["items"][0]
    assert first["severity_origin"] == "calculated" and first["max_cvss_score"] is None and first["severity"] == "critical"
    assert first["vex"] == {"effective": "none", "decided": 0, "stale": 0, "conflicting": 0, "awaiting_review": 0, "reopened": 0}
    assert body["summary"]["risk"]["kev"] == 1 and body["summary"]["risk"]["calculated_only"] == 1
    assert [i["canonical_id"] for i in _list(api, people["viewer"], project_a, exploited="kev")["items"]] == [CVE3]
    assert [i["canonical_id"] for i in _list(api, people["viewer"], project_a, severity="unscored")["items"]] == [CVE2]
    assert [i["canonical_id"] for i in _list(api, people["viewer"], project_a, risk_level="undetermined")["items"]] == [CVE2]
    assert len(_list(api, people["viewer"], project_a, vex_state="no_decision")["items"]) == 3
    # an analyst decision changes the status AND the ranking of that pair (and only an analyst decision does)
    key = world["keys"][LODASH]
    d = api.post(f"{V}/decisions", params={"project_id": str(project_a.id)},
                 json={"canonical_id": CVE1, "identity_key": key, "status": "not_affected",
                       "justification": "vulnerable_code_not_in_execute_path"}, headers=people["analyst"])
    assert d.status_code == 201, d.text
    after = _list(api, people["viewer"], project_a, sort="risk")
    cve1 = next(i for i in after["items"] if i["canonical_id"] == CVE1)
    assert cve1["vex"]["effective"] == "mixed" and cve1["vex"]["decided"] == 1             # the orphan pair is undecided
    assert [i["canonical_id"] for i in _list(api, people["viewer"], project_a, vex_state="not_affected")["items"]] == [CVE1]
    # the riskiest pair of CVE1 is now the orphan one (not_affected pairs rank last)
    rows = {r["identity_key"]: r for r in prio.pair_rows(db, world["analysis"], vex=True, canonical_id=CVE1)}
    assert rows[key]["risk_level"] == "not_affected" and rows[world["keys"][NOASSET]]["risk_level"] == "critical"


def test_vulnerability_severity_prefers_a_source_score_over_a_higher_calculated_one(db, api, people, project_a, world):
    """Regression (2026-12-04 audit): CVE1 matched through an OSV record with only a vector (calculated 9.8) AND through
    an NVD record with a source score (7.5). The documented rule is "source score first": the vulnerability shows 7.5
    labelled 'source', in the 'high' band - not 9.8 labelled 'source' (the old max over per-pair scores)."""
    nvd = _vuln(db, CVE1, CVE1, source="nvd", base=7.5, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    db.add(_match(world["analysis"], world["keys"][LEFTPAD], nvd, match_class="probable", source="nvd"))
    db.commit()
    item = next(i for i in _list(api, people["viewer"], project_a)["items"] if i["canonical_id"] == CVE1)
    assert (item["severity_origin"], float(item["severity_score"]), item["severity"]) == ("source", 7.5, "high")
    assert [i["canonical_id"] for i in _list(api, people["viewer"], project_a, severity="critical")["items"]] == []
    assert CVE1 in [i["canonical_id"] for i in _list(api, people["viewer"], project_a, severity="high")["items"]]
    # pair-level risk is unchanged: the lodash pair is still assessed on its own (calculated) score
    rows = {r["identity_key"]: r for r in prio.pair_rows(db, world["analysis"], vex=True, canonical_id=CVE1)}
    assert (rows[world["keys"][LODASH]]["sev_origin"], float(rows[world["keys"][LODASH]]["sev_score"])) == ("calculated", 9.8)


def test_the_list_never_shows_an_imported_statement_as_a_decision(db, api, people, project_a, world):
    p = {"project_id": str(project_a.id)}
    r = api.post(f"{V}/documents", params=p | {"file_name": "vex.json"}, content=openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/a"),
                 headers=people["analyst"] | {"content-type": "application/json"})
    assert r.status_code == 202
    item = next(i for i in _list(api, people["viewer"], project_a)["items"] if i["canonical_id"] == CVE1)
    assert item["vex"]["effective"] == "none" and item["vex"]["awaiting_review"] == 1 and item["risk"]["level"] != "not_affected"


def test_vulnerability_detail_has_explained_risk_exploitation_and_link_safety(db, api, people, project_a, world):
    db.add(VulnEpssScore(cve_id=CVE1, epss=0.6, percentile=0.99, score_date=date(2026, 12, 1)))
    db.commit()
    body = api.get(f"{API}/vulnerabilities/{CVE1}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    risks = {r["identity_key"]: r for r in body["risk"]}
    lodash = risks[world["keys"][LODASH]]
    assert lodash["severity_origin"] == "calculated" and lodash["calculated_score"] == 9.8 and lodash["source_score"] is None
    assert lodash["exploit"] == "epss_high" and "EPSS probability 0.600" in lodash["explanation"]
    assert lodash["criticality"] is None and lodash["score"] is None and "asset_criticality" in lodash["unknowns"]
    assert body["exploitation"]["epss"][0]["cve_id"] == CVE1 and body["exploitation"]["kev"] == []
    sev = body["records"][0]["severities"][0]
    assert sev["base_score"] is None and sev["calculated_base_score"] == 9.8 and sev["calculation_code"] == "calculated"


# ---------------------------------------------------------------- B: KEV / EPSS import and rescoring (as the CLI does)

@contextmanager
def _nested(db):
    with db.begin_nested():
        yield db.connection()


class _Engine:
    """store_* and rescore take an engine; inside the test transaction each begin() is a SAVEPOINT."""

    def __init__(self, db):
        self.db = db

    def begin(self):
        return _nested(self.db)


def test_kev_and_epss_imports_record_runs_and_history(db):
    kev = exploit.parse_kev(b'{"catalogVersion": "1", "count": 2, "vulnerabilities": [{"cveID": "CVE-2099-0201", "dateAdded": "2026-11-01"},'
                            b'{"cveID": "CVE-2099-0202", "dateAdded": "2026-11-02"}]}')
    counts = exploit.store_kev(_Engine(db), kev, file_label="kev.json", file_sha256="a" * 64, file_size=10)
    assert (counts["inserted"], counts["removed"]) == (2, 0)
    newer = exploit.parse_kev(b'{"catalogVersion": "2", "count": 1, "vulnerabilities": [{"cveID": "CVE-2099-0202", "dateAdded": "2026-11-02"}]}')
    counts = exploit.store_kev(_Engine(db), newer, file_label="kev.json", file_sha256="b" * 64, file_size=10)
    assert (counts["updated"], counts["removed"]) == (1, 1)
    gone = db.scalar(select(VulnKevEntry).where(VulnKevEntry.cve_id == "CVE-2099-0201"))
    assert gone.removed_at is not None                                     # kept as history, no longer known-exploited
    epss_old = exploit.parse_epss(b"#model_version:v1,score_date:2026-12-02\ncve,epss,percentile\nCVE-2099-0202,0.5,0.9\n")
    epss_new = exploit.parse_epss(b"#model_version:v1,score_date:2026-12-01\ncve,epss,percentile\nCVE-2099-0202,0.1,0.5\n")
    exploit.store_epss(_Engine(db), epss_old, file_label="e.csv", file_sha256="c" * 64, file_size=5)
    exploit.store_epss(_Engine(db), epss_new, file_label="e.csv", file_sha256="d" * 64, file_size=5)
    row = db.scalar(select(VulnEpssScore).where(VulnEpssScore.cve_id == "CVE-2099-0202"))
    assert float(row.epss) == 0.5 and row.score_date == date(2026, 12, 2)  # an older file never overwrites a newer score
    runs = db.scalars(select(VulnSyncRun.source).where(VulnSyncRun.source.in_(("kev", "epss")))).all()
    assert sorted(runs) == ["epss", "epss", "kev", "kev"]


def test_kev1_an_older_catalogue_is_refused_atomically_and_force_is_recorded(db):
    """KEV-1 (2026-12-09): an older catalogue never marks the current listings removed unless explicitly forced."""
    current = exploit.parse_kev(b'{"catalogVersion": "5", "count": 1, "vulnerabilities": '
                                b'[{"cveID": "CVE-2099-0301", "dateAdded": "2026-11-01"}]}')
    exploit.store_kev(_Engine(db), current, file_label="kev.json", file_sha256="e" * 64, file_size=10)
    older = exploit.parse_kev(b'{"catalogVersion": "4", "count": 1, "vulnerabilities": '
                              b'[{"cveID": "CVE-2099-0302", "dateAdded": "2026-11-02"}]}')
    runs_before = len(db.scalars(select(VulnSyncRun.id)).all())
    with pytest.raises(exploit.ExploitFileRejected) as exc:
        exploit.store_kev(_Engine(db), older, file_label="kev.json", file_sha256="f" * 64, file_size=10)
    assert exc.value.code == "kev_catalogue_older"
    listed = db.scalar(select(VulnKevEntry).where(VulnKevEntry.cve_id == "CVE-2099-0301"))
    assert listed.removed_at is None                                       # nothing removed
    assert db.scalar(select(VulnKevEntry).where(VulnKevEntry.cve_id == "CVE-2099-0302")) is None
    assert len(db.scalars(select(VulnSyncRun.id)).all()) == runs_before          # no run row either
    exploit.store_kev(_Engine(db), older, file_label="kev.json", file_sha256="f" * 64, file_size=10, force=True)
    run = db.scalar(select(VulnSyncRun).where(VulnSyncRun.source == "kev", VulnSyncRun.file_sha256 == "f" * 64))
    assert "forced:kev_catalogue_older" in run.error_codes


def _intelligence(api, people):
    r = api.get(f"{API}/vulnerability-intelligence/status", headers=people["viewer"])
    assert r.status_code == 200, r.text
    return r.json()


def test_intelligence_status_in_every_import_state_including_kev_and_epss_runs(db, api, people):
    """Regression for the 500 (KeyError 'epss'): completed KEV/EPSS runs are recorded in vuln_sync_runs, which the
    status grouped by source and looked up in a dict holding only osv/nvd. Unstubbed: real repository, real route."""
    base = _intelligence(api, people)                                       # whatever the catalogue holds now
    # 2026-12-10 the response gained the ADDITIVE fields kev, epss and latest_runs (consumed by the frontend's
    # intelligence-sources panel); every original field keeps its meaning. P0-03 (2026-12-11): assert the full
    # contract instead of the pre-12-10 key set, and compare the OSV/NVD catalogue fields, which a KEV/EPSS
    # import must not change.
    core = {"osv", "nvd", "total_active", "sufficient_for_analysis", "live_synchronisation"}
    assert set(base) == core | {"kev", "epss", "latest_runs"}
    assert set(vuln_repo.intelligence_status(db)) == {"osv", "nvd"}

    def catalogue(status):
        return {k: status[k] for k in core}

    kev = exploit.parse_kev(b'{"catalogVersion": "1", "count": 1, "vulnerabilities": [{"cveID": "CVE-2099-0211", "dateAdded": "2026-11-01"}]}')
    exploit.store_kev(_Engine(db), kev, file_label="kev.json", file_sha256="1" * 64, file_size=10)
    after_kev = _intelligence(api, people)
    assert catalogue(after_kev) == catalogue(base)                          # KEV only: no 500, catalogue unchanged
    assert after_kev["kev"]["active"] >= 1 and "kev" in after_kev["latest_runs"]   # and the KEV import is reported
    epss = exploit.parse_epss(b"#model_version:v1,score_date:2026-12-02\ncve,epss,percentile\nCVE-2099-0211,0.5,0.9\n")
    exploit.store_epss(_Engine(db), epss, file_label="e.csv", file_sha256="2" * 64, file_size=5)
    after_epss = _intelligence(api, people)
    assert catalogue(after_epss) == catalogue(base)                         # KEV and EPSS: no 500, catalogue unchanged
    assert after_epss["epss"]["scores"] >= 1 and "epss" in after_epss["latest_runs"]

    far = datetime(2099, 1, 1, tzinfo=UTC)
    run = dict(file_label="f.json", file_sha256="3" * 64, file_size=1, finished_at=far)
    db.add_all([VulnSyncRun(source="osv", status="failed", **run),         # a failed run is not an import
                VulnSyncRun(source="nvd", status="completed", **run),
                VulnSyncRun(source="epss", status="completed", **run | {"finished_at": far + timedelta(days=1)})])
    db.flush()
    st = _intelligence(api, people)
    assert st["osv"]["last_import_at"] == base["osv"]["last_import_at"]
    assert st["nvd"]["last_import_at"].startswith("2099-01-01")             # the later EPSS run is not an NVD import

    _record(db, source="osv", source_id="GHSA-2345-cfgh-jmpq")
    db.add(VulnSourceRecord(source="osv", source_id="GHSA-3456-cfgh-jmpq", canonical_id="GHSA-3456-cfgh-jmpq",
                            status="withdrawn", withdrawn_at=far, modified_at=far, raw_sha256="0" * 64))
    _record(db, source="nvd", source_id="CVE-2099-0212", status="rejected")
    db.flush()
    st = _intelligence(api, people)
    assert (st["osv"]["active"], st["osv"]["withdrawn"], st["nvd"]["rejected"]) == (
        base["osv"]["active"] + 1, base["osv"]["withdrawn"] + 1, base["nvd"]["rejected"] + 1)
    assert st["total_active"] == base["total_active"] + 1 and st["sufficient_for_analysis"] is True


def test_rescore_fills_calculated_scores_and_keeps_source_scores(db):
    rec = _record(db, source_id="GHSA-rrrr-qqqq-vvvv")
    db.add_all([VulnSeverity(record_id=rec.id, ordinal=0, kind="cvss", cvss_version="3.1", vector=V31_CRIT),
                VulnSeverity(record_id=rec.id, ordinal=1, kind="cvss", cvss_version="4.0",
                             vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
                VulnSeverity(record_id=rec.id, ordinal=2, kind="cvss", cvss_version="3.1", vector="garbage", base_score=7.0)])
    db.flush()
    exploit.rescore(_Engine(db))
    rows = db.scalars(select(VulnSeverity).where(VulnSeverity.record_id == rec.id).order_by(VulnSeverity.ordinal)).all()
    for r in rows:
        db.refresh(r)
    assert [(float(r.calculated_base_score) if r.calculated_base_score is not None else None, r.calculation_code) for r in rows] == [
        (9.8, "calculated"), (None, "cvss_v4_calculation_unsupported"), (None, "cvss_version_mismatch")]
    assert float(rows[2].base_score) == 7.0                                # the source score is never replaced


# ---------------------------------------------------------------- E: stale decisions are pair-specific (SQL = Python)

def test_a_new_analysis_stales_only_the_pairs_whose_evidence_changed(db, api, people, project_a, world):
    p = {"project_id": str(project_a.id)}
    k_lodash, k_left = world["keys"][LODASH], world["keys"][LEFTPAD]
    for cve, key in ((CVE1, k_lodash), (CVE2, k_left)):
        assert api.post(f"{V}/decisions", params=p, json={"canonical_id": cve, "identity_key": key, "status": "affected"},
                        headers=people["analyst"]).status_code == 201
    assert all(d.evidence_digest for d in db.scalars(select(VexDecision)))
    # a new analysis: CVE1/lodash identical; CVE2/left-pad now confirmed (changed); the old analysis is superseded
    r1, r2, r3 = world["records"]
    new = _analysis(db, project_a, completed_at=world["analysis"].completed_at + timedelta(days=1),
                    requested_at=world["analysis"].requested_at + timedelta(days=1))
    for k in world["keys"].values():
        db.add(_result(new, k))
    db.flush()
    db.add_all([_match(new, k_lodash, r1, evaluated_version="4.17.20", fixed_versions=["4.17.21"]),
                _match(new, k_left, r2, match_class="confirmed", evaluated_version="1.3.0"),
                _match(new, k_lodash, r3, match_class="probable", source="nvd")])
    db.commit()
    sql = vex_repo.pair_summaries(db, project_a.id, new)
    assert sql[(CVE1, k_lodash)]["review_state"] == "decided" and sql[(CVE1, k_lodash)]["effective_status"] == "affected"
    assert sql[(CVE2, k_left)]["review_state"] == "stale" and sql[(CVE2, k_left)]["effective_status"] is None
    _, matches, statements, decisions = vex_repo.reconciliation_inputs(db, project_a.id, analysis=new)
    python = {(r.canonical_id, r.identity_key): r for r in reconcile(matches, statements, decisions, new.completed_at)}
    for pair, row in sql.items():
        assert (row["review_state"], row["effective_status"]) == (python[pair].review_state, python[pair].effective_status), pair
    assert "match_evidence_changed" in python[(CVE2, k_left)].review_reasons
    # history is never rewritten
    assert db.scalar(text("SELECT count(*) FROM vex_decision_events")) == 2


# ---------------------------------------------------------------- F/H: asynchronous import and withdrawn re-import

def _upload(api, headers, project, body, **params):
    return api.post(f"{V}/documents", params={"project_id": str(project.id), "file_name": "vex.json"} | params, content=body,
                    headers=headers | {"content-type": "application/json"})


def _doc(api, headers, project, doc_id):
    return api.get(f"{V}/documents/{doc_id}", params={"project_id": str(project.id)}, headers=headers).json()


def test_asynchronous_import_states_and_audit(db, api, people, project_a, world, _inline_imports):
    r = _upload(api, people["analyst"], project_a, openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/async"))
    assert r.status_code == 202 and r.json()["import_status"] == "queued" and r.json()["format"] is None
    done = _doc(api, people["viewer"], project_a, r.json()["id"])
    assert done["import_status"] == "completed" and done["processing_started_at"] and done["processing_finished_at"]
    assert done["statement_count"] == 1 and done["correlation"] == {"resolved": 1} and _inline_imports.results == ["completed"]
    events = audits(db, project_a, "sbom.vex_")
    assert events[0] == "sbom.vex_upload_requested" and "sbom.vex_import_completed" in events
    doc = db.get(VexDocument, uuid.UUID(r.json()["id"]))
    db.refresh(doc)
    assert doc.content is not None and doc.error_code is None


def test_invalid_documents_fail_in_the_background_without_keeping_bytes(db, api, people, project_a, world):
    r = _upload(api, people["analyst"], project_a, b'{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{}]}')
    assert r.status_code == 202
    failed = _doc(api, people["viewer"], project_a, r.json()["id"])
    assert failed["import_status"] == "failed" and failed["error_code"] and failed["validation_errors"]
    doc = db.get(VexDocument, uuid.UUID(r.json()["id"]))
    db.refresh(doc)
    assert doc.content is None and db.scalar(text("SELECT count(*) FROM vex_statements WHERE document_id = :d"), {"d": doc.id}) == 0
    # retry = upload the same bytes again: a failed attempt never blocks it
    assert _upload(api, people["analyst"], project_a, b'{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{}]}').status_code == 202


def test_a_queued_duplicate_is_refused_and_capacity_is_bounded(db, api, people, project_a, world, monkeypatch):
    class Parked(InlineImportExecutor):
        def submit(self, reservation, fn, *args):           # accepted but not run yet: the document stays queued
            reservation.release()

    monkeypatch.setattr(vex_executor_module, "executor", Parked(db))
    body = openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/dup")
    first = _upload(api, people["analyst"], project_a, body)
    assert first.status_code == 202 and _doc(api, people["viewer"], project_a, first.json()["id"])["import_status"] == "queued"
    dup = _upload(api, people["analyst"], project_a, body)
    assert dup.status_code == 409 and dup.json()["detail"]["existing_document_id"] == first.json()["id"]
    full = vex_executor_module.VexImportExecutor(concurrency=1, max_waiting=0)
    full.reserve()
    monkeypatch.setattr(vex_executor_module, "executor", full)
    busy = _upload(api, people["analyst"], project_a, openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/other"))
    assert busy.status_code == 503 and busy.headers["retry-after"] == "30"
    assert db.scalar(text("SELECT count(*) FROM vex_documents WHERE project_id = :p"), {"p": project_a.id}) == 1   # nothing stored


def test_stale_pending_imports_are_abandoned_at_the_next_upload(db, api, people, project_a, world, monkeypatch):
    class Parked(InlineImportExecutor):
        def submit(self, reservation, fn, *args):
            reservation.release()

    monkeypatch.setattr(vex_executor_module, "executor", Parked(db))
    first = _upload(api, people["analyst"], project_a, openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/old"))
    db.execute(text("UPDATE vex_documents SET created_at = now() - interval '2 hours' WHERE id = :d"), {"d": first.json()["id"]})
    db.commit()
    assert _doc(api, people["viewer"], project_a, first.json()["id"])["stalled"] is True
    _upload(api, people["analyst"], project_a, openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/new"))
    old = _doc(api, people["viewer"], project_a, first.json()["id"])
    assert (old["import_status"], old["error_code"], old["stalled"]) == ("failed", "abandoned", False)


def test_withdrawn_bytes_are_reimported_only_explicitly_as_a_new_unreviewed_document(db, api, people, project_a, world):
    p = {"project_id": str(project_a.id)}
    key = world["keys"][LODASH]
    body = openvex([st(LODASH, vuln=CVE1)], doc_id="https://e.x/withdraw")
    original = _upload(api, people["analyst"], project_a, body).json()
    stmt = api.get(f"{V}/statements", params=p, headers=people["viewer"]).json()["items"][0]
    assert api.post(f"{V}/decisions", params=p, json={"canonical_id": CVE1, "identity_key": key, "status": "not_affected",
                                                      "justification": "vulnerable_code_not_present", "statement_id": stmt["id"],
                                                      "statement_verdict": "accepted"}, headers=people["analyst"]).status_code == 201
    assert api.post(f"{V}/documents/{original['id']}/withdraw", params=p, json={"reason": "retracted"},
                    headers=people["analyst"]).status_code == 200
    refused = _upload(api, people["analyst"], project_a, body)
    assert refused.status_code == 409 and refused.json()["detail"] == {"code": "withdrawn_document", "existing_document_id": original["id"]}
    again = _upload(api, people["analyst"], project_a, body, reimport="true")
    assert again.status_code == 202 and again.json()["reimport_of_id"] == original["id"]
    new_doc = _doc(api, people["viewer"], project_a, again.json()["id"])
    assert new_doc["import_status"] == "completed" and new_doc["lifecycle_status"] == "active"
    assert _doc(api, people["viewer"], project_a, original["id"])["lifecycle_status"] == "withdrawn"   # history kept
    # the decision accepted the WITHDRAWN statement: it stays stale; the new statement is unreviewed, nothing reactivated
    analysis = vuln_repo.latest_analysis(db, project_a.id, completed=True)
    row = vex_repo.pair_summaries(db, project_a.id, analysis, canonical_id=CVE1, identity_key=key)[(CVE1, key)]
    assert row["review_state"] == "stale" and row["effective_status"] is None
    assert "sbom.vex_document_reimported" in audits(db, project_a, "sbom.vex_")
    assert _upload(api, people["analyst"], project_a, body, reimport="true").status_code == 409     # now live again: duplicate


# ---------------------------------------------------------------- asset risk context

def test_asset_context_is_validated_and_audited(db, project_a, asset_a, admin):
    asset_service.update_asset(db, asset_a.id, asset_service.AssetUpdate(criticality="high", exposure="internal"), actor=admin)
    meta = db.execute(text("SELECT metadata FROM audit_events WHERE event_type = 'asset.updated' AND asset_id = :a "
                           "ORDER BY occurred_at DESC LIMIT 1"), {"a": asset_a.id}).scalar_one()
    assert meta["criticality_before"] is None and meta["criticality_after"] == "high" and meta["exposure_after"] == "internal"
    asset_service.update_asset(db, asset_a.id, asset_service.AssetUpdate(criticality=None), actor=admin)
    db.refresh(asset_a)
    assert asset_a.criticality is None and asset_a.exposure == "internal"
    with pytest.raises(IntegrityError):
        with db.begin_nested():
            db.execute(text("UPDATE assets SET criticality = 'extreme' WHERE id = :a"), {"a": asset_a.id})
    with pytest.raises(Exception):
        asset_service.AssetUpdate(exposure="dmz")
