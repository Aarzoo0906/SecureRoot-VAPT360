"""Project-level SBOM vulnerability API (checkpoint 2A.4). Database-free: run with --noconftest.

The real routes, guards, schemas and request_analysis run in a FastAPI test
client; authentication is the real bearer check (401) or an overridden
current user, project access is tests.sbom_api_support.FakeAccess (the same
decisions as ensure_project), and the repository is replaced by in-memory
data. Repository SQL is compiled offline for PostgreSQL to check project
scoping and limits. PostgreSQL execution needs an approved disposable database.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql

from app.api.deps import get_current_user
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.modules import ModuleRegistry, build_default_registry, mount_enabled_modules
from app.modules.sbom.module import MODULE as SBOM
from app.modules.sbom_vulnerabilities import executor as executor_module
from app.modules.sbom_vulnerabilities import prioritisation as prio
from app.modules.sbom_vulnerabilities import repository as repo
from app.modules.sbom_vulnerabilities import routes, service
from app.modules.sbom_vulnerabilities.executor import AnalysisExecutor
from tests.sbom_api_support import FakeAccess, World, make_user
from tests.test_sbom_vuln_analysis_service import FakeDb

API = "/api/v1/sbom"
NOW = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
KEY = "a" * 64


def analysis_row(project_id, status="completed", **kw):
    base = dict(id=uuid.uuid4(), project_id=project_id, status=status, requested_at=NOW, started_at=NOW,
                completed_at=NOW if status == "completed" else None, failed_at=None, error_code=None, active_document_count=2,
                latest_document_imported_at=NOW, catalogue_snapshot_at=NOW, catalogue_record_count=10, component_count=3,
                identified_component_count=2, unidentified_component_count=1, confirmed_match_count=1, probable_match_count=1,
                insufficient_match_count=0, no_match_count=4)
    return SimpleNamespace(**(base | kw))


def match_row(**kw):
    base = dict(identity_key=KEY, source_record_id=uuid.uuid4(), source="osv", source_id="GHSA-35jh-r3h4-6jhm",
                canonical_id="CVE-2021-23337", match_class="confirmed", matched_identifier="npm lodash", evaluated_version="4.17.20",
                comparator="semver", matched_range={"kind": "range"}, fixed_versions=["4.17.21"], reasons=["version_in_range"],
                evidence={"evidence_version": 1}, package_name="lodash", package_name_original="lodash", ecosystem="npm",
                purl="pkg:npm/lodash@4.17.20", cpe=None, summary="<script>alert(1)</script> prototype pollution")
    return base | kw


@pytest.fixture
def env(monkeypatch):
    world = World()
    project, other_same_org, foreign = world.project(world.org_a), world.project(world.org_a), world.project(world.org_b)
    users = {"admin": make_user(UserRole.ADMIN, world.org_a), "analyst": make_user(UserRole.ANALYST, world.org_a),
             "viewer": make_user(UserRole.VIEWER, world.org_a), "reader": make_user(UserRole.ANALYST, world.org_a),
             "outsider": make_user(UserRole.ANALYST, world.org_a), "foreign_admin": make_user(UserRole.ADMIN, world.org_b),
             "super_admin": make_user(UserRole.SUPER_ADMIN, world.org_a)}
    world.join(project, users["analyst"], "analyst")
    world.join(project, users["viewer"], "viewer")
    world.join(project, users["reader"], "viewer")                 # an analyst account with only a viewer project role
    world.join(other_same_org, users["outsider"], "analyst")
    data = {"analysis": {project.id: analysis_row(project.id)}, "identities": 3, "catalogue": 10, "calls": [],
            "matches": [match_row(), match_row(source="nvd", source_id="CVE-2021-23337", match_class="probable", fixed_versions=[],
                                              identity_key="c" * 64, matched_identifier="a:lodash:lodash")],
            "db": FakeDb(), "submitted": [], "audits": []}

    def latest(db, pid, completed=False):
        a = data["analysis"].get(pid)
        return a if a is not None and (not completed or a.status == "completed") else None

    def list_v(db, analysis, **kw):
        data["calls"].append(("list", analysis.project_id, kw))
        # Phase 2 completion: the prioritised SQL row (prioritisation.list_vulnerabilities)
        return ([{"canonical_id": "CVE-2021-23337", "best_rank": 0, "component_count": 2, "confirmed": 1, "probable": 1,
                  "insufficient": 0, "sources": ["nvd", "osv"], "max_score": 7.2, "max_calculated": 7.5, "severity_score": 7.2,
                  "severity_origin": "source", "summary": "prototype pollution", "risk_level": "high", "risk_score": None,
                  "kev": False, "epss": None, "decided": 0, "n_effective": 0, "one_effective": None, "stale": 0,
                  "conflicting": 0, "awaiting_review": 0, "reopened": 0, "linked": 1, "linked_open": 1}], 1)

    def matches_for(db, analysis, canonical_id=None, identity_key=None):
        data["calls"].append(("matches", analysis.project_id, canonical_id, identity_key))
        return [m for m in data["matches"] if (canonical_id is None or m["canonical_id"] == canonical_id)
                and (identity_key is None or m["identity_key"] == identity_key)]

    monkeypatch.setattr(repo, "latest_analysis", latest)
    monkeypatch.setattr(repo, "inventory_state", lambda db, pid: (2, NOW, data["identities"]))
    monkeypatch.setattr(repo, "catalogue_state", lambda db: (NOW, data["catalogue"]))
    monkeypatch.setattr(repo, "mark_abandoned", lambda db, pid: [])
    monkeypatch.setattr(prio, "list_vulnerabilities", list_v)
    risk_stub = lambda db, a, vex, document_id=None: {"by_level": {"high": 1}, "kev": 0, "epss_elevated": 0,  # noqa: E731
                                                      "calculated_only": 0, "unscored": 0, "with_stale_decisions": 0,
                                                      "linked_to_findings": 1}
    monkeypatch.setattr(prio, "risk_summary", risk_stub)
    # 2026-12-10 (RW-11): the route reads page + summary through one call; the seam delegates to the same two stubs.
    monkeypatch.setattr(prio, "list_with_risk_summary", lambda db, a, **kw: (
        *list_v(db, a, **kw), risk_stub(db, a, kw["vex"], kw.get("document_id"))))
    monkeypatch.setattr(prio, "exploit_data_available", lambda db: (False, False))
    monkeypatch.setattr(prio, "pair_rows", lambda db, a, **kw: (data["calls"].append(("pairs", a.project_id, kw)), [])[1])
    monkeypatch.setattr(repo, "exploitation_for", lambda db, cves: {"kev": [], "epss": []})
    # 2026-12-10: the status route also reports the KEV/EPSS catalogue state (global, no tenant data).
    monkeypatch.setattr(repo, "exploitation_status", lambda db: {"kev": {"active": 0, "removed": 0}, "epss": {"scores": 0}})
    monkeypatch.setattr(repo, "latest_runs", lambda db: {})
    monkeypatch.setattr(repo, "vulnerability_summary", lambda db, a: {"vulnerabilities": 1, "with_confirmed": 1, "probable_only": 0,
                                                                       "insufficient_only": 0, "affected_components": 2})
    monkeypatch.setattr(repo, "matches_for", matches_for)
    monkeypatch.setattr(repo, "records_detail", lambda db, ids: [{
        "id": ids[0], "source": "osv", "source_id": "GHSA-35jh-r3h4-6jhm", "canonical_id": "CVE-2021-23337", "status": "active",
        "vuln_status": None, "source_identifier": None, "schema_version": "1.6.0", "published_at": NOW, "modified_at": NOW,
        "withdrawn_at": None, "summary": "<b>x</b>", "details": "<img src=x onerror=alert(1)>", "aliases": ["CVE-2021-23337"],
        "severities": [{"kind": "cvss", "cvss_version": "3.1", "vector": "CVSS:3.1/AV:N", "base_score": None, "base_severity": None,
                        "source_label": None, "metric_type": None}],
        "references": [{"url": "https://example.com/a", "ref_type": "ADVISORY", "source_label": None, "tags": []}],
        "affected": [{"ecosystem": "npm", "package_name": "lodash", "purl": None, "cpe_criteria": None,
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}], "versions": [],
                      "versions_truncated": False, "configuration_ref": None}]}])
    monkeypatch.setattr(repo, "cve_aliases", lambda db, a, v: ["CVE-2021-23337"])
    monkeypatch.setattr(repo, "related_findings", lambda db, pid, cves: (data["calls"].append(("findings", pid, cves)), [
        SimpleNamespace(id=uuid.uuid4(), title="Prototype pollution", severity=SimpleNamespace(value="high"),
                        status=SimpleNamespace(value="open"), asset_id=uuid.uuid4(), scanner="nuclei", cve_ids=["CVE-2021-23337"],
                        last_seen_at=NOW)])[1])
    monkeypatch.setattr(repo, "component_result", lambda db, a, k: SimpleNamespace(
        identity_key=k, identification_status="identified", identifier_kind="purl", ecosystem="npm", package_name="lodash",
        package_name_original="lodash", evaluated_version="4.17.20", version_source="purl", purl="pkg:npm/lodash@4.17.20", cpe=None,
        reason_code=None, confirmed_count=1, probable_count=0, insufficient_count=0, no_match_count=0) if k == KEY else None)
    monkeypatch.setattr(repo, "component_in_inventory", lambda db, pid, k: k in (KEY, "e" * 64))
    monkeypatch.setattr(repo, "intelligence_status", lambda db: {"osv": {"active": 7, "withdrawn": 1, "rejected": 0, "last_import_at": NOW},
                                                                 "nvd": {"active": 3, "withdrawn": 0, "rejected": 2, "last_import_at": None}})
    monkeypatch.setattr(service, "run_analysis", lambda *a: data["submitted"].append(a))
    monkeypatch.setattr(service.audit_service, "record", lambda db, event, **kw: data["audits"].append(event))
    monkeypatch.setattr(executor_module, "executor", AnalysisExecutor())
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    rate_limit.limiter.reset()
    return {"world": world, "project": project, "other": other_same_org, "foreign": foreign, "access": FakeAccess(world),
            "data": data, **users}


def client(env, who="analyst", *, sbom=True, vuln=True):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": sbom,
                                                                    "feature_sbom_vulnerabilities_enabled": vuln}))
    app.include_router(router)
    app.dependency_overrides[routes.get_access] = lambda: env["access"]
    app.dependency_overrides[get_db] = lambda: env["data"]["db"]
    if who is not None:
        app.dependency_overrides[get_current_user] = lambda: env[who]
    return TestClient(app)


def pid(env, key="project"):
    return {"project_id": str(env[key].id)}


# ---------------------------------------------------------------- feature flag and OpenAPI

def _openapi(sbom, vuln, modules=None):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": sbom,
                                                                    "feature_sbom_vulnerabilities_enabled": vuln}), modules)
    app.include_router(router)
    return app.openapi()


def test_routes_exist_only_when_both_flags_are_on():
    vuln_paths = lambda spec: sorted(p for p in spec["paths"] if "vulnerab" in p)      # noqa: E731
    assert vuln_paths(_openapi(False, False)) == [] and vuln_paths(_openapi(False, True)) == []
    assert vuln_paths(_openapi(True, False)) == []
    assert vuln_paths(_openapi(True, True)) == [
        "/api/v1/sbom/components/{identity_key}/vulnerabilities", "/api/v1/sbom/vulnerabilities",
        "/api/v1/sbom/vulnerabilities/{vuln_id}", "/api/v1/sbom/vulnerabilities/{vuln_id}/findings",
        "/api/v1/sbom/vulnerabilities/{vuln_id}/links", "/api/v1/sbom/vulnerabilities/{vuln_id}/promote",
        "/api/v1/sbom/vulnerabilities/{vuln_id}/promotion",
        "/api/v1/sbom/vulnerability-analyses", "/api/v1/sbom/vulnerability-analyses/latest",
        "/api/v1/sbom/vulnerability-intelligence/status"]
    # Phase 2 completion: the Finding Management link routes exist only with both flags on as well
    links = lambda spec: sorted(p for p in spec["paths"] if "finding" in p)              # noqa: E731
    assert links(_openapi(True, False)) == [] and links(_openapi(False, False)) == []
    assert links(_openapi(True, True)) == ["/api/v1/sbom/finding-links/{link_id}", "/api/v1/sbom/findings/{finding_id}/sbom-links",
                                           "/api/v1/sbom/vulnerabilities/{vuln_id}/findings"]


def test_openapi_is_unchanged_when_the_vulnerability_flag_is_off():
    sbom_only = ModuleRegistry()
    sbom_only.register(SBOM)
    assert _openapi(True, False) == _openapi(True, False, sbom_only)                   # SBOM on: exactly the Phase 1 document
    assert _openapi(False, False)["paths"] == {} == _openapi(False, True)["paths"]       # everything off: nothing added
    assert [m.key for m in build_default_registry()] == ["ai-assistant", "container-scanning", "notifications", "sbom", "sbom-vex", "sbom-vulnerabilities"]   # Phase 2B adds VEX (off by default)


def test_disabled_feature_returns_404_for_every_route(env):
    c = client(env, sbom=True, vuln=False)
    for method, path in (("get", f"{API}/vulnerabilities"), ("post", f"{API}/vulnerability-analyses"),
                         ("get", f"{API}/vulnerability-analyses/latest"), ("get", f"{API}/vulnerability-intelligence/status")):
        assert getattr(c, method)(path, params=pid(env)).status_code == 404


# ---------------------------------------------------------------- authentication, RBAC, isolation

def test_every_route_requires_authentication(env):
    c = client(env, who=None)
    for method, path in (("get", f"{API}/vulnerabilities"), ("get", f"{API}/vulnerabilities/CVE-2021-23337"),
                         ("get", f"{API}/vulnerabilities/CVE-2021-23337/findings"), ("get", f"{API}/components/{KEY}/vulnerabilities"),
                         ("post", f"{API}/vulnerability-analyses"), ("get", f"{API}/vulnerability-analyses/latest"),
                         ("get", f"{API}/vulnerability-intelligence/status")):
        assert getattr(c, method)(path, params=pid(env)).status_code == 401, path


@pytest.mark.parametrize("who,code", [("analyst", 202), ("admin", 202), ("viewer", 403), ("reader", 403), ("super_admin", 403),
                                      ("outsider", 404), ("foreign_admin", 404)])
def test_starting_an_analysis_needs_an_analyst_or_admin_with_project_write(env, who, code):
    r = client(env, who).post(f"{API}/vulnerability-analyses", params=pid(env))
    assert r.status_code == code, r.text
    assert bool(env["data"]["submitted"]) == (code == 202)


@pytest.mark.parametrize("who,code", [("viewer", 200), ("analyst", 200), ("admin", 200), ("outsider", 404), ("foreign_admin", 404),
                                      ("super_admin", 403)])
def test_reads_follow_project_membership_and_organisation(env, who, code):
    c = client(env, who)
    for path in (f"{API}/vulnerabilities", f"{API}/vulnerabilities/CVE-2021-23337", f"{API}/vulnerabilities/CVE-2021-23337/findings",
                 f"{API}/components/{KEY}/vulnerabilities", f"{API}/vulnerability-analyses/latest"):
        assert c.get(path, params=pid(env)).status_code == code, path


def test_another_projects_ids_are_not_found_and_never_queried(env):
    c = client(env, "analyst")
    for key in ("other", "foreign"):
        assert c.get(f"{API}/vulnerabilities", params=pid(env, key)).status_code == 404
    assert all(call[1] == env["project"].id for call in env["data"]["calls"])


# ---------------------------------------------------------------- analysis lifecycle

def test_analysis_request_returns_202_with_the_queued_analysis_and_audits(env):
    r = client(env).post(f"{API}/vulnerability-analyses", params=pid(env))
    assert r.status_code == 202 and r.json()["analysis"]["status"] == "queued"
    assert env["data"]["audits"] == ["sbom.vulnerability_analysis_requested"]


def test_duplicate_busy_and_refused_requests(env):
    env["data"]["db"] = FakeDb(duplicate=True)
    r = client(env).post(f"{API}/vulnerability-analyses", params=pid(env))
    assert (r.status_code, r.json()["detail"]) == (409, "analysis_already_running")
    env["data"]["db"] = FakeDb()
    full = AnalysisExecutor(concurrency=1, max_waiting=0)
    full.reserve()
    executor_module.executor = full
    r = client(env).post(f"{API}/vulnerability-analyses", params=pid(env))
    assert (r.status_code, r.json()["detail"], r.headers["retry-after"]) == (503, "analysis_capacity_busy", "60")
    executor_module.executor = AnalysisExecutor()
    env["data"]["identities"] = 0
    r = client(env).post(f"{API}/vulnerability-analyses", params=pid(env))
    assert (r.status_code, r.json()["detail"]) == (422, "no_active_sbom_components")
    env["data"]["identities"], env["data"]["catalogue"] = 3, 0
    r = client(env).post(f"{API}/vulnerability-analyses", params=pid(env))
    assert (r.status_code, r.json()["detail"]) == (422, "catalogue_empty")


def test_rate_limit_is_six_requests_per_user(env, monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: True)
    rate_limit.limiter.reset()
    c = client(env)
    codes = [c.post(f"{API}/vulnerability-analyses", params=pid(env)).status_code for _ in range(7)]
    assert codes == [202] * 6 + [429]
    rate_limit.limiter.reset()


def test_latest_reports_freshness_and_whether_analysis_is_possible(env):
    body = client(env, "viewer").get(f"{API}/vulnerability-analyses/latest", params=pid(env)).json()
    assert body["analysis"]["status"] == "completed" and body["latest_completed"]["id"] == body["analysis"]["id"]
    assert body["freshness"]["stale"] is False and body["freshness"]["newer_intelligence"] is False and body["can_analyse"] is True
    env["data"]["analysis"][env["project"].id] = analysis_row(env["project"].id, active_document_count=1)
    body = client(env, "viewer").get(f"{API}/vulnerability-analyses/latest", params=pid(env)).json()
    assert body["freshness"]["stale"] is True and "document_count_changed" in body["freshness"]["stale_reasons"]
    env["data"]["analysis"] = {}
    body = client(env, "viewer").get(f"{API}/vulnerability-analyses/latest", params=pid(env)).json()
    assert body["analysis"] is None and body["freshness"] is None


# ---------------------------------------------------------------- vulnerabilities

def test_list_passes_validated_filters_and_returns_summary(env):
    r = client(env).get(f"{API}/vulnerabilities", params=pid(env) | {"q": "lodash", "match_class": "confirmed", "ecosystem": "npm",
                                                                    "severity": "high", "source": "osv", "sort": "components",
                                                                    "limit": 25, "offset": 50})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["items"][0] | {} == body["items"][0] and body["items"][0]["best_match_class"] == "confirmed"
    assert body["items"][0]["severity"] == "high" and body["items"][0]["max_cvss_score"] == 7.2
    assert body["items"][0]["severity_score"] == 7.2 and body["items"][0]["severity_origin"] == "source"
    assert body["items"][0]["risk"] == {"level": "high", "score": None, "provisional": True}
    assert body["items"][0]["vex"] is None and body["items"][0]["findings"] == {"linked": 1, "open": 1}   # VEX module off
    assert body["summary"]["vulnerabilities"] == 1 and (body["limit"], body["offset"]) == (25, 50)
    assert body["summary"]["risk"]["by_level"] == {"high": 1} and body["summary"]["risk"]["kev_data_available"] is False
    (_, project_id, kw), = [c for c in env["data"]["calls"] if c[0] == "list"]
    assert project_id == env["project"].id and kw == {"vex": False, "q": "lodash", "match_class": "confirmed", "ecosystem": "npm",
                                                      "source": "osv", "severity": "high", "risk_level": None, "exploited": None,
                                                      "vex_state": None, "sort": "components", "limit": 25, "offset": 50,
                                                      "document_id": None}             # Phase 3: no document filter


@pytest.mark.parametrize("params", [{"limit": 201}, {"limit": 0}, {"offset": -1}, {"offset": 100_001}, {"severity": "urgent"},
                                    {"match_class": "no_match"}, {"source": "github"}, {"sort": "random"}, {"q": "x" * 201},
                                    {"q": ""}, {"project_id": "not-a-uuid"}])
def test_invalid_list_parameters_are_rejected(env, params):
    assert client(env).get(f"{API}/vulnerabilities", params=pid(env) | params).status_code == 422


def test_list_without_a_completed_analysis_is_empty(env):
    env["data"]["analysis"] = {}
    body = client(env).get(f"{API}/vulnerabilities", params=pid(env)).json()
    assert body == {"analysis": None, "items": [], "total": 0, "limit": 50, "offset": 0, "summary": None}


def test_detail_returns_records_and_matches_with_source_text_as_plain_strings(env):
    body = client(env).get(f"{API}/vulnerabilities/CVE-2021-23337", params=pid(env)).json()
    assert body["canonical_id"] == "CVE-2021-23337" and len(body["matches"]) == 2
    assert body["records"][0]["details"] == "<img src=x onerror=alert(1)>"          # data, never transformed into markup
    nvd = [m for m in body["matches"] if m["source"] == "nvd"][0]
    assert nvd["match_class"] == "probable" and nvd["fixed_versions"] == []


@pytest.mark.parametrize("vuln_id,code", [("CVE-2099-0001", 404), ("bad id", 422), ("x" * 101, 422), ("../../etc", 404)])
def test_detail_of_unmatched_or_invalid_ids(env, vuln_id, code):
    assert client(env).get(f"{API}/vulnerabilities/{vuln_id}", params=pid(env)).status_code == code


def test_related_findings_are_project_scoped_read_only_and_bounded(env):
    body = client(env).get(f"{API}/vulnerabilities/CVE-2021-23337/findings", params=pid(env)).json()
    assert body["cve_ids_searched"] == ["CVE-2021-23337"] and body["limit"] == 50
    assert body["items"][0]["severity"] == "high" and body["items"][0]["status"] == "open"
    assert [c for c in env["data"]["calls"] if c[0] == "findings"] == [("findings", env["project"].id, ["CVE-2021-23337"])]
    assert client(env).get(f"{API}/vulnerabilities/CVE-2099-0001/findings", params=pid(env)).status_code == 404


def test_component_vulnerabilities(env):
    body = client(env).get(f"{API}/components/{KEY}/vulnerabilities", params=pid(env)).json()
    assert body["result"]["identification_status"] == "identified" and [m["identity_key"] for m in body["matches"]] == [KEY]
    body = client(env).get(f"{API}/components/{'e' * 64}/vulnerabilities", params=pid(env)).json()
    assert body["result"] is None and body["matches"] == []                       # in the inventory, not in the analysis
    assert client(env).get(f"{API}/components/{'f' * 64}/vulnerabilities", params=pid(env)).status_code == 404
    assert client(env).get(f"{API}/components/{'A' * 64}/vulnerabilities", params=pid(env)).status_code == 422


def test_intelligence_status_shows_global_counts_only(env):
    body = client(env, "viewer").get(f"{API}/vulnerability-intelligence/status").json()
    assert body["osv"]["active"] == 7 and body["nvd"]["rejected"] == 2 and body["total_active"] == 10
    assert body["sufficient_for_analysis"] is True and body["live_synchronisation"] is False
    assert body["kev"]["active"] == 0 and body["epss"]["scores"] == 0 and body["latest_runs"] == {}


# ---------------------------------------------------------------- repository SQL (compiled offline)

def _sql(stmt) -> str:
    return " ".join(str(stmt.compile(dialect=postgresql.dialect())).split())


class CaptureDb:
    def __init__(self):
        self.statements = []

    def execute(self, stmt, *a, **k):
        self.statements.append(stmt)
        return SimpleNamespace(all=lambda: [], scalars=lambda: iter([]), one=lambda: (0, None), scalar_one=lambda: 0)


def test_related_findings_sql_is_project_scoped_contained_and_limited():
    db = CaptureDb()
    pid_ = uuid.uuid4()
    repo.related_findings(db, pid_, ["CVE-2021-23337", "CVE-2021-44228"])
    sql = _sql(db.statements[0])
    assert "findings.project_id = %(project_id_1)s" in sql and sql.count("findings.cve_ids @>") == 2 and "LIMIT" in sql
    assert db.statements[0]._limit_clause.value == 50
    assert repo.related_findings(CaptureDb(), pid_, []) == []


def test_intelligence_status_reads_only_catalogue_sources():
    """Regression (KeyError 'epss'): vuln_sync_runs also holds KEV/EPSS runs; both queries are limited to osv/nvd."""
    db = CaptureDb()
    assert repo.intelligence_status(db) == {s: {"active": 0, "withdrawn": 0, "rejected": 0, "last_import_at": None}
                                            for s in ("osv", "nvd")}                       # empty catalogue
    counts, runs = (_sql(st) for st in db.statements)
    assert "vuln_source_records.source IN" in counts
    assert "vuln_sync_runs.source IN" in runs and "vuln_sync_runs.status =" in runs
    assert repo.CATALOGUE_SOURCES == ("osv", "nvd")


def test_inventory_chunks_are_keyset_paged_and_limited_to_500():
    sql = _sql(_chunk_stmt())
    assert "DISTINCT ON (sbom_components.identity_key)" in sql and "sbom_components.project_id" in sql
    assert "sbom_documents.archived_at IS NULL" in sql and "sbom_documents.import_status" in sql and "LIMIT" in sql


def _chunk_stmt():
    db = CaptureDb()
    repo.component_chunk(db, uuid.uuid4(), "0" * 64)
    stmt = db.statements[0]
    assert stmt._limit_clause.value == repo.CHUNK == 500
    return stmt


def test_vulnerability_groups_are_scoped_to_analysis_and_project():
    a = SimpleNamespace(id=uuid.uuid4(), project_id=uuid.uuid4())
    sql = _sql(repo.vulnerability_groups(a, q="lo%d_sh", match_class="probable", ecosystem="npm", source="nvd"))
    for fragment in ("sbom_component_vulnerability_matches.analysis_id =", "sbom_component_vulnerability_matches.project_id =",
                     "GROUP BY sbom_component_vulnerability_matches.canonical_id", "ESCAPE"):
        assert fragment in sql, fragment
    assert repo._like("lo%d_sh") == "%lo\\%d\\_sh%"


def test_catalogue_candidates_read_only_active_records():
    db = CaptureDb()
    repo.osv_candidates(db, {("npm", "lodash")})
    assert "vuln_source_records.status = %(status_1)s" in _sql(db.statements[0])
    db = CaptureDb()
    repo.nvd_candidates(db, {("apache", "log4j")})
    assert "vuln_affected_packages.source = %(source_1)s" in _sql(db.statements[0])


# ---------------------------------------------------------------- the flag itself

def test_vulnerability_flag_defaults_to_false_and_needs_sbom(monkeypatch):
    from app.core.config import Settings
    from app.modules.sbom_vulnerabilities.module import MODULE
    assert Settings.model_fields["feature_sbom_vulnerabilities_enabled"].default is False
    assert get_settings().feature_sbom_vulnerabilities_enabled is False
    monkeypatch.setenv("FEATURE_SBOM_VULNERABILITIES_ENABLED", "true")
    only_vuln = Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1:1/x")
    assert only_vuln.feature_sbom_vulnerabilities_enabled is True and MODULE.is_enabled(only_vuln) is False
    monkeypatch.setenv("FEATURE_SBOM_ENABLED", "true")
    both = Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1:1/x")
    assert MODULE.is_enabled(both) is True
    monkeypatch.setenv("FEATURE_SBOM_VULNERABILITIES_ENABLED", "maybe")
    with pytest.raises(ValueError):
        Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1:1/x")
