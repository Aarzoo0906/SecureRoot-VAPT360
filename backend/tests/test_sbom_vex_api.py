"""VEX API (Phase 2B). Database-free: run with --noconftest.

The real routes, guards, schemas, parser and reconciliation run in a FastAPI test
client; authentication is the real bearer check (401) or an overridden current
user, project access is tests.sbom_api_support.FakeAccess (the same decisions as
ensure_project), and the repository / service writes are replaced by in-memory
stand-ins. PostgreSQL behaviour (RLS, grants, constraints, the real service) is
covered by tests/test_sbom_vex_database.py on a disposable database.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from app.api.deps import get_current_user
from app.core import rate_limit
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.modules import mount_enabled_modules
from app.modules.sbom_vex.executor import ImportCapacityExceeded
from app.modules.sbom_vex import repository as repo
from app.modules.sbom_vex import routes, service
from app.modules.sbom_vex.reconciliation import MatchView, StatementView, reconcile
from app.modules.sbom_vulnerabilities import repository as analysis_repo
from tests.sbom_api_support import FakeAccess, World, make_user

API = "/api/v1/sbom/vex"
NOW = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)
KEY = "a" * 64
CVE = "CVE-2099-0001"
OPENVEX = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.com/vex/1", "author": "Example <b>Corp</b>",
           "timestamp": "2026-12-01T00:00:00Z", "version": 1,
           "statements": [{"vulnerability": {"name": CVE}, "products": [{"@id": "pkg:npm/p2a-lodash@4.17.20"}],
                           "status": "not_affected", "justification": "vulnerable_code_not_present"}]}


def doc_row(project_id, **kw):
    base = dict(id=uuid.uuid4(), project_id=project_id, file_name="vex.json", media_type="application/json", file_size=100,
                document_sha256="0" * 64, import_status="completed", format="openvex", spec_version="0.2.0",
                source_document_id="https://example.com/vex/1", source_version=1, author="<script>alert(1)</script>", author_role=None,
                publisher=None, issued_at=NOW, source_updated_at=None, provenance="unverified", lifecycle_status="active",
                superseded_by_id=None, withdrawn_at=None, withdrawal_reason=None, statement_count=1, correlated_at=NOW,
                uploaded_by_id=None, created_at=NOW, validation_errors=[], validation_warnings=[],
                processing_started_at=None, processing_finished_at=None, error_code=None, reimport_of_id=None)
    return SimpleNamespace(**(base | kw))


def decision_row(project_id, **kw):
    base = dict(id=uuid.uuid4(), project_id=project_id, canonical_id=CVE, identity_key=KEY, status="not_affected",
                justification="component_not_present", state="decided", comment="checked", evidence_refs=[], remediation=None,
                statement_id=None, statement_verdict=None, decided_by_id=None, version=1, created_at=NOW, updated_at=NOW)
    return SimpleNamespace(**(base | kw))


class Db:
    """Only what the routes touch directly (the decision lookup in _pairs)."""

    def __init__(self, data):
        self.data = data

    def scalars(self, stmt):
        return list(self.data["decisions"].values())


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
    world.join(project, users["reader"], "viewer")
    world.join(other_same_org, users["outsider"], "analyst")
    doc = doc_row(project.id)
    dec = decision_row(project.id)
    data = {"doc": doc, "duplicate": None, "imported": [], "rejected": [], "duplicates": [], "calls": [], "decisions": {str(dec.id): dec},
            "decision": dec, "statements": [], "matches": [MatchView(CVE, KEY, "confirmed", ("osv",))], "writes": []}
    data["db"] = Db(data)

    def guard(pid):
        assert pid == project.id, "a repository call named another project"

    def list_documents(db, pid, **kw):
        guard(pid)
        data["calls"].append(("list_documents", kw))
        return [data["doc"]], 1

    def stmt_row():
        st = SimpleNamespace(id=uuid.uuid4(), document_id=doc.id, ordinal=0, vulnerability_id=CVE, vulnerability_aliases=[],
                             canonical_id=CVE, vulnerability_resolution="identifier", product_ref="pkg:npm/p2a-lodash@4.17.20",
                             product_purl="pkg:npm/p2a-lodash@4.17.20", product_cpe=None, status="not_affected", status_source="not_affected",
                             justification="vulnerable_code_not_present", justification_source="vulnerable_code_not_present",
                             impact_statement="<img src=x onerror=alert(1)>", action_statement=None, detail=None, responses=[],
                             statement_timestamp=None, correlation_status="resolved", correlation_reason=None,
                             source_statement={"status": "not_affected"})
        return st, doc

    def list_statements(db, pid, **kw):
        guard(pid)
        data["calls"].append(("list_statements", kw))
        rows = [stmt_row()] if kw.get("canonical_id") in (None, CVE) else []
        return rows, len(rows)

    analysis = SimpleNamespace(id=uuid.uuid4(), completed_at=NOW)

    def inputs(db, pid, canonical_id=None, identity_key=None, pairs=None, analysis=None):
        guard(pid)
        data["calls"].append(("reconcile", canonical_id, identity_key, pairs))
        keep = lambda c, k: (canonical_id in (None, c) and identity_key in (None, k)  # noqa: E731
                             and (pairs is None or (c, k) in pairs))
        return (analysis, [m for m in data["matches"] if keep(m.canonical_id, m.identity_key)],
                [x for x in data["statements"] if keep(x.canonical_id, x.identity_key)], [])

    # Stand-ins for the SQL pair summary (repository.pair_page / pair_counts): the same rules via the Python reconciler.
    def _all(pid):
        return reconcile(list(data["matches"]), list(data["statements"]), [], NOW)

    def pair_page(db, pid, analysis_, *, status=None, source=None, review_required=None, conflict=None, review_state=None, q=None,
                  canonical_id=None, identity_key=None, canonical_ids=None, limit=50, offset=0):
        guard(pid)
        data["calls"].append(("pair_page", limit, offset))
        rs = [r for r in _all(pid) if (status is None or r.effective_status == status) and (source is None or r.effective_source == source)
              and (review_required is None or r.review_required == review_required) and (conflict is None or r.conflict == conflict)
              and (review_state is None or r.review_state == review_state) and (not q or q.lower() in r.canonical_id.lower())
              and canonical_id in (None, r.canonical_id) and identity_key in (None, r.identity_key)
              and (canonical_ids is None or r.canonical_id in canonical_ids)]
        rs.sort(key=lambda r: (not r.review_required, not r.conflict, r.canonical_id, r.identity_key))
        return [(r.canonical_id, r.identity_key) for r in rs[offset:offset + limit]], len(rs)

    def pair_counts(db, pid, analysis_):
        guard(pid)
        rs = _all(pid)
        return {"pairs": len(rs), "conflicts": sum(r.conflict for r in rs), "review_required": sum(r.review_required for r in rs),
                "with_statements": sum(bool(r.statements) for r in rs), "decided": sum(r.effective_source == "analyst" for r in rs),
                "unreviewed_matches": sum(bool(r.match_class) and r.effective_source == "none" for r in rs),
                "awaiting_review": sum(r.review_state == "awaiting_review" for r in rs), "components_by_status": {},
                "review_states": {}}

    monkeypatch.setattr(analysis_repo, "latest_analysis", lambda db, pid, completed=False: (guard(pid), analysis)[1])
    monkeypatch.setattr(repo, "pair_page", pair_page)
    monkeypatch.setattr(repo, "pair_counts", pair_counts)
    monkeypatch.setattr(repo, "correlation_stale", lambda db, pid, latest: (guard(pid), False)[1])

    monkeypatch.setattr(repo, "active_duplicate", lambda db, pid, sha: (guard(pid), data["duplicate"])[1])
    monkeypatch.setattr(repo, "list_documents", list_documents)
    monkeypatch.setattr(repo, "document", lambda db, pid, did: (guard(pid), data["doc"] if did == data["doc"].id else None)[1])
    monkeypatch.setattr(repo, "document_correlation", lambda db, pid, did: (guard(pid), {"resolved": 1})[1])
    monkeypatch.setattr(repo, "list_statements", list_statements)
    monkeypatch.setattr(repo, "statement", lambda db, pid, sid: (guard(pid), None)[1])
    monkeypatch.setattr(repo, "statement_components", lambda db, pid, ids: (guard(pid), {})[1])
    monkeypatch.setattr(repo, "component_names", lambda db, pid, keys: (guard(pid), {k: {"name": "p2a-lodash", "version": "4.17.20"}
                                                                                    for k in keys})[1])
    monkeypatch.setattr(repo, "reconciliation_inputs", inputs)
    monkeypatch.setattr(repo, "intelligence", lambda db, cid: {"canonical_id": cid, "identifiers": {"cve": [cid]}, "sources": [],
                                                               "latest_source_import_at": None, "catalogue_snapshot_at": None, "conflicts": []})
    monkeypatch.setattr(repo, "component_in_project", lambda db, pid, k: (guard(pid), k == KEY)[1])
    monkeypatch.setattr(repo, "latest_inventory_import", lambda db, pid: (guard(pid), NOW)[1])
    monkeypatch.setattr(repo, "document_counts", lambda db, pid: (guard(pid), {"active": 1})[1])
    monkeypatch.setattr(repo, "statement_status_counts", lambda db, pid: (guard(pid), {"not_affected": 1})[1])
    monkeypatch.setattr(repo, "unresolved_counts", lambda db, pid: (guard(pid), {"resolved": 1})[1])
    monkeypatch.setattr(repo, "decision", lambda db, pid, did: (guard(pid), data["decisions"].get(str(did)))[1])
    monkeypatch.setattr(repo, "history", lambda db, pid, did: (guard(pid), [])[1])

    def imported(db, user, project_, upload, parsed):
        data["imported"].append((project_.id, upload, parsed))
        return data["doc"]

    def requested(db, user, project_, upload, *, reimport=False):
        """Phase 2 completion (F): the queue contract of service.request_import (the real one runs against PostgreSQL in
        tests/test_phase2_completion_database.py): duplicates 409, capacity 503, otherwise a queued document."""
        guard(project_.id)
        if data["duplicate"] is not None:
            data["duplicates"].append(data["duplicate"])
            raise service.VexRefused("duplicate_document", 409, existing_document_id=str(data["duplicate"]))
        if data.get("busy"):
            raise ImportCapacityExceeded()
        data["imported"].append((project_.id, upload, reimport))
        return doc_row(project_.id, import_status="queued", format=None, statement_count=0, correlated_at=None,
                       created_at=datetime.now(UTC))

    def rejected(db, user, project_, upload, exc):
        data["rejected"].append((project_.id, exc.code))
        return doc_row(project_.id, import_status="failed")

    monkeypatch.setattr(service, "import_document", imported)
    monkeypatch.setattr(service, "request_import", requested)
    monkeypatch.setattr(service, "record_rejected", rejected)
    monkeypatch.setattr(service, "record_duplicate", lambda db, user, p, upload, existing: data["duplicates"].append(existing))
    for name in ("withdraw", "recorrelate", "create_decision", "update_decision", "reopen_decision"):
        monkeypatch.setattr(service, name, (lambda n: lambda *a, **k: (data["writes"].append(n), data["decision"] if "decision" in n
                                                                      else data["doc"])[1])(name))
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    rate_limit.limiter.reset()
    return {"world": world, "project": project, "other": other_same_org, "foreign": foreign, "access": FakeAccess(world),
            "data": data, **users}


def settings(sbom=True, vuln=True, vex=True):
    return get_settings().model_copy(update={"feature_sbom_enabled": sbom, "feature_sbom_vulnerabilities_enabled": vuln,
                                             "feature_sbom_vex_enabled": vex})


def client(env, who="analyst", **flags):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, settings(**flags))
    app.include_router(router)
    app.dependency_overrides[routes.get_access] = lambda: env["access"]
    app.dependency_overrides[get_db] = lambda: env["data"]["db"]
    if who is not None:
        app.dependency_overrides[get_current_user] = lambda: env[who]
    return TestClient(app)


def pid(env, key="project"):
    return {"project_id": str(env[key].id)}


def _openapi(**flags):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, settings(**flags))
    app.include_router(router)
    return app.openapi()


READS = [("get", "/documents"), ("get", "/statements"), ("get", "/reconciliation"), ("get", f"/vulnerabilities/{CVE}"),
         ("get", f"/components/{KEY}"), ("get", "/overview"), ("get", "/status")]


def writes(env):
    doc, dec = env["data"]["doc"].id, env["data"]["decision"].id
    return [("post", "/documents", None), ("post", f"/documents/{doc}/withdraw", {}), ("post", f"/documents/{doc}/correlate", None),
            ("post", "/decisions", {"canonical_id": CVE, "identity_key": KEY, "status": "affected"}),
            ("patch", f"/decisions/{dec}", {"status": "fixed", "expected_version": 1}),
            ("post", f"/decisions/{dec}/reopen", {"expected_version": 1})]


# ---------------------------------------------------------------- feature flag and OpenAPI

def test_the_vex_flag_defaults_to_false():
    assert Settings.model_fields["feature_sbom_vex_enabled"].default is False
    assert get_settings().feature_sbom_vex_enabled is False


@pytest.mark.parametrize("sbom,vuln,vex,mounted", [(False, False, False, False), (True, True, False, False), (True, False, True, False),
                                                    (False, True, True, False), (False, False, True, False), (True, True, True, True)])
def test_routes_exist_only_when_all_three_flags_are_on(sbom, vuln, vex, mounted):
    paths = sorted(p for p in _openapi(sbom=sbom, vuln=vuln, vex=vex)["paths"] if p.startswith(API))
    assert bool(paths) is mounted
    if mounted:
        assert len(paths) == 15


def test_openapi_is_unchanged_when_the_vex_flag_is_off():
    assert _openapi(vex=False) == _openapi(sbom=True, vuln=True, vex=False)
    without = _openapi(vex=False)["paths"]
    with_vex = _openapi(vex=True)["paths"]
    assert {p: v for p, v in with_vex.items() if not p.startswith(API)} == without


def test_disabled_feature_returns_404_for_every_route(env):
    for flags in ({"vex": False}, {"vuln": False}, {"sbom": False}):
        c = client(env, **flags)
        for method, path in READS:
            assert getattr(c, method)(API + path, params=pid(env)).status_code == 404, (flags, path)


# ---------------------------------------------------------------- authentication, RBAC, isolation

def test_every_route_requires_authentication(env):
    c = client(env, who=None)
    for method, path in READS:
        assert getattr(c, method)(API + path, params=pid(env)).status_code == 401, path
    for method, path, body in writes(env):
        assert c.request(method.upper(), API + path, params=pid(env), json=body).status_code == 401, path


@pytest.mark.parametrize("who", ["viewer", "reader", "super_admin"])
def test_viewers_can_never_modify(env, who):
    c = client(env, who)
    for method, path, body in writes(env):
        r = c.request(method.upper(), API + path, params=pid(env), json=body)
        assert r.status_code in (403, 404), (path, r.status_code)
    assert env["data"]["writes"] == [] and env["data"]["imported"] == []


def test_viewers_can_read(env):
    c = client(env, "viewer")
    for method, path in READS:
        assert getattr(c, method)(API + path, params=pid(env)).status_code == 200, path


@pytest.mark.parametrize("who", ["outsider", "foreign_admin"])
def test_another_project_or_organisation_sees_nothing(env, who):
    c = client(env, who)
    for method, path in READS:
        assert getattr(c, method)(API + path, params=pid(env)).status_code == 404, path
    for method, path, body in writes(env):
        assert c.request(method.upper(), API + path, params=pid(env), json=body).status_code == 404, path
    assert env["data"]["calls"] == [] and env["data"]["writes"] == []


@pytest.mark.parametrize("who", ["analyst", "admin"])
def test_analysts_and_admins_can_write(env, who):
    c = client(env, who)
    for method, path, body in writes(env)[1:]:
        assert c.request(method.upper(), API + path, params=pid(env), json=body).status_code in (200, 201), path
    assert env["data"]["writes"] == ["withdraw", "recorrelate", "create_decision", "update_decision", "reopen_decision"]


# ---------------------------------------------------------------- uploads

def _upload(c, env, body: bytes, content_type="application/json"):
    return c.post(f"{API}/documents", params=pid(env) | {"file_name": "vex.json"}, content=body, headers={"content-type": content_type})


def test_a_valid_document_is_queued_for_asynchronous_import(env):
    """Phase 2 completion (F): 202 with the queued document (the job record); never reported imported before the
    background transaction commits."""
    body = json.dumps(OPENVEX).encode()
    r = _upload(client(env), env, body)
    assert r.status_code == 202, r.text
    (project_id, upload, reimport), = env["data"]["imported"]
    assert project_id == env["project"].id and upload.content == body and reimport is False
    assert upload.sha256 == hashlib.sha256(body).hexdigest() and upload.file_name == "vex.json"
    assert r.json()["import_status"] == "queued" and r.json()["correlation"] == {} and r.json()["stalled"] is False


def test_reimport_is_passed_only_when_requested_explicitly(env):
    c = client(env)
    assert c.post(f"{API}/documents", params=pid(env) | {"reimport": "true"}, content=json.dumps(OPENVEX).encode(),
                  headers={"content-type": "application/json"}).status_code == 202
    assert [x[2] for x in env["data"]["imported"]] == [True]
    assert c.post(f"{API}/documents", params=pid(env) | {"reimport": "maybe"}, content=b"{}",
                  headers={"content-type": "application/json"}).status_code == 422


def test_import_capacity_busy_is_503_with_retry_after(env):
    env["data"]["busy"] = True
    r = _upload(client(env), env, json.dumps(OPENVEX).encode())
    assert r.status_code == 503 and r.json()["detail"] == "import_capacity_busy" and r.headers["retry-after"] == "30"


def test_a_structurally_invalid_document_is_validated_in_the_background(env):
    """JSON that is not valid VEX passes the cheap upload checks; the background import records it as failed
    (tests/test_phase2_completion_database.py)."""
    r = _upload(client(env), env, b'{"bomFormat": "CycloneDX", "specVersion": "1.2"}')
    assert r.status_code == 202 and env["data"]["rejected"] == []


@pytest.mark.parametrize("body, code", [(b"", "not_json"), (b"[1, 2]", "not_json"), (b"\xff\xfe\x00", "not_utf8")])
def test_non_json_objects_are_recorded_as_failed_without_queueing(env, body, code):
    r = _upload(client(env), env, body)
    assert r.status_code == 422 and r.json()["detail"]["code"] == code and r.json()["detail"]["document_id"]
    assert env["data"]["rejected"] == [(env["project"].id, code)] and env["data"]["imported"] == []


def test_xml_is_refused_without_parsing(env):
    r = _upload(client(env), env, b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><bom>&e;</bom>",
                "application/xml")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "unsupported_format"


def test_a_duplicate_is_refused_before_parsing(env):
    env["data"]["duplicate"] = uuid.uuid4()
    r = _upload(client(env), env, json.dumps(OPENVEX).encode())
    assert r.status_code == 409 and r.json()["detail"]["code"] == "duplicate_document"
    assert env["data"]["duplicates"] == [env["data"]["duplicate"]] and env["data"]["imported"] == []


def test_multipart_and_oversized_uploads_are_refused(env):
    c = client(env)
    assert _upload(c, env, b"--x\r\n", "multipart/form-data; boundary=x").status_code == 415
    big = b" " * (5 * 1024 * 1024 + 1)
    assert _upload(c, env, big).status_code == 413
    assert env["data"]["imported"] == [] and env["data"]["rejected"] == []


def test_uploads_are_rate_limited_per_user(env, monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: True)
    rate_limit.limiter.reset()
    c = client(env)
    codes = [_upload(c, env, json.dumps(OPENVEX).encode()).status_code for _ in range(11)]
    assert codes[:10] == [202] * 10 and codes[10] == 429
    rate_limit.limiter.reset()


# ---------------------------------------------------------------- reads

def test_reconciliation_is_explainable_and_review_first(env):
    env["data"]["statements"] = [StatementView("s1", "d1", CVE, KEY, "not_affected", None, None, None, "Vendor", NOW, NOW)]
    r = client(env, "viewer").get(f"{API}/reconciliation", params=pid(env))
    assert r.status_code == 200
    item, = r.json()["items"]
    assert item["review_required"] and item["review_reasons"] == ["statement_awaiting_review", "not_affected_without_justification"]
    assert item["match_class"] == "confirmed" and item["component"]["name"] == "p2a-lodash"
    assert r.json()["counts"]["review_required"] == 1


def test_an_unreviewed_not_affected_statement_never_suppresses_the_match_through_the_api(env):
    """M1 regression: a justified not_affected statement stays advisory; the pair awaits review and the match is unchanged."""
    env["data"]["statements"] = [StatementView("s1", "d1", CVE, KEY, "not_affected", "vulnerable_code_not_present", None, None,
                                               "Vendor", NOW, NOW)]
    c = client(env, "viewer")
    item, = c.get(f"{API}/reconciliation", params=pid(env)).json()["items"]
    assert (item["vex_status"], item["effective_status"], item["effective_source"], item["review_state"]) == \
        ("not_affected", None, "none", "awaiting_review")
    assert item["match_class"] == "confirmed" and item["statements"][0]["review"] == "unreviewed"
    assert c.get(f"{API}/reconciliation", params=pid(env) | {"status": "not_affected"}).json()["total"] == 0
    assert c.get(f"{API}/reconciliation", params=pid(env) | {"review_state": "awaiting_review"}).json()["total"] == 1
    assert c.get(f"{API}/reconciliation", params=pid(env) | {"source": "vex"}).status_code == 422     # no such source any more
    assert c.get(f"{API}/reconciliation", params=pid(env) | {"review_state": "trusted"}).status_code == 422


def test_reconciliation_pages_in_the_repository_and_reconciles_only_the_page(env):
    """M2: the route asks the repository for one page and reconciles exactly those pairs."""
    env["data"]["matches"] = [MatchView(f"CVE-2099-{1000 + i}", KEY, "probable", ("nvd",)) for i in range(7)]
    body = client(env, "viewer").get(f"{API}/reconciliation", params=pid(env) | {"limit": 3, "offset": 3}).json()
    assert body["total"] == 7 and [i["canonical_id"] for i in body["items"]] == ["CVE-2099-1003", "CVE-2099-1004", "CVE-2099-1005"]
    narrowed = [c for c in env["data"]["calls"] if c[0] == "reconcile"]
    assert narrowed and all(c[3] is not None and len(c[3]) <= 3 for c in narrowed)


def test_vulnerability_view_includes_statements_and_intelligence(env):
    r = client(env, "viewer").get(f"{API}/vulnerabilities/{CVE}", params=pid(env))
    assert r.status_code == 200
    body = r.json()
    assert body["intelligence"]["identifiers"] == {"cve": [CVE]}
    assert body["statements"][0]["impact_statement"] == "<img src=x onerror=alert(1)>"
    assert client(env).get(f"{API}/vulnerabilities/CVE-2099-9999", params=pid(env)).status_code == 404


def test_unknown_component_is_404_and_identifiers_are_validated(env):
    c = client(env)
    assert c.get(f"{API}/components/{'b' * 64}", params=pid(env)).status_code == 404
    assert c.get(f"{API}/components/not-a-key", params=pid(env)).status_code == 422
    assert c.get(f"{API}/vulnerabilities/<script>", params=pid(env)).status_code in (404, 422)
    assert c.get(f"{API}/documents", params=pid(env) | {"limit": 201}).status_code == 422


def test_status_states_provenance_is_unverified_and_no_signature_check(env):
    body = client(env, "viewer").get(f"{API}/status", params=pid(env)).json()
    assert body["provenance"] == "unverified" and body["signature_verification"] is False
    assert {f["format"] for f in body["supported_formats"]} == {"cyclonedx", "openvex"}


# ---------------------------------------------------------------- decision validation

@pytest.mark.parametrize("body", [
    {"canonical_id": CVE, "identity_key": KEY, "status": "not_affected"},                                  # no justification or comment
    {"canonical_id": CVE, "identity_key": KEY, "status": "exploitable"},                                   # not a VEX status
    {"canonical_id": CVE, "identity_key": KEY, "status": "affected", "justification": "because"},          # unknown justification
    {"canonical_id": CVE, "identity_key": "x" * 64, "status": "affected"},
    {"canonical_id": "<b>", "identity_key": KEY, "status": "affected"},
    {"canonical_id": CVE, "identity_key": KEY, "status": "affected", "statement_verdict": "accepted"},     # verdict without statement
    {"canonical_id": CVE, "identity_key": KEY, "status": "affected", "evidence_refs": ["javascript://alert(1)"]},
    {"canonical_id": CVE, "identity_key": KEY, "status": "affected", "evidence_refs": ["x"] * 21},
    {"canonical_id": CVE, "identity_key": KEY, "status": "affected", "comment": "x" * 4001},
    {"canonical_id": CVE, "identity_key": KEY, "status": "affected", "organization_id": str(uuid.uuid4())},  # extra fields refused
])
def test_invalid_decisions_are_refused(env, body):
    assert client(env).post(f"{API}/decisions", params=pid(env), json=body).status_code == 422
    assert env["data"]["writes"] == []


def test_updates_need_an_expected_version(env):
    dec = env["data"]["decision"].id
    assert client(env).patch(f"{API}/decisions/{dec}", params=pid(env), json={"status": "fixed"}).status_code == 422
    assert client(env).post(f"{API}/decisions/{uuid.uuid4()}/reopen", params=pid(env), json={"expected_version": 1}).status_code == 404


def test_service_refusals_become_fixed_codes(env, monkeypatch):
    def refuse(*a, **k):
        raise service.VexRefused("decision_changed", 409, current_version=2)
    monkeypatch.setattr(service, "update_decision", refuse)
    dec = env["data"]["decision"].id
    r = client(env).patch(f"{API}/decisions/{dec}", params=pid(env), json={"status": "fixed", "expected_version": 1})
    assert r.status_code == 409 and r.json()["detail"] == {"code": "decision_changed", "current_version": 2}
