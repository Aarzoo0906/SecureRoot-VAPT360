"""Phase 2B VEX tables and service in PostgreSQL (migration a4c6e8f0b2d1).

DATABASE-BACKED. Like every such test it runs through tests/conftest.py, which
upgrades TEST_DATABASE_URL to head at session start: run it only against an
approved, freshly created disposable database (never vapt360 / vapt360_test).

Covered here (what the in-memory API tests cannot prove): RLS policies and
exact grants, append-only decision history, constraints, the real upload ->
parse -> store -> correlate path through the HTTP routes, supersession,
withdrawal, re-correlation, analyst decisions with optimistic concurrency,
project / organisation isolation, and the audit trail.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.modules.sbom_vex import executor as vex_executor_module
from app.modules.sbom_vex.executor import VexImportExecutor
from app.api.routes import auth as auth_routes
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.sbom_vex import MAX_SOURCE_STATEMENT_BYTES, VexDecision, VexDecisionEvent, VexDocument, VexStatement
from app.models.vulnerability import VulnAlias
from app.modules import mount_enabled_modules
from tests.conftest import _login
from tests.sbom_parser_support import as_json, cyclonedx
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole
from tests.test_sbom_vuln_database import _analysis, _match, _record, _result

TABLES = ("vex_documents", "vex_statements", "vex_statement_components", "vex_decisions", "vex_decision_events")
PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
APP_EXPECTED = {"vex_documents": {"SELECT", "INSERT", "UPDATE"}, "vex_statements": {"SELECT", "INSERT", "UPDATE"},
                "vex_statement_components": {"SELECT", "INSERT", "DELETE"}, "vex_decisions": {"SELECT", "INSERT", "UPDATE"},
                "vex_decision_events": {"SELECT", "INSERT"}}
V = "/api/v1/sbom/vex"
CVE = "CVE-2099-0001"
LODASH = "pkg:npm/p2b-lodash@4.17.20"
ONLY_B = "pkg:npm/p2b-only-b@1.0.0"
GHSA = "GHSA-cfgh-2345-jmpq"
NOW = datetime(2026, 12, 2, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    rate_limit.limiter.reset()


class InlineImportExecutor(VexImportExecutor):
    """Runs the REAL service.run_import synchronously at submit, on its own Session over the test connection (so it
    sees the test transaction; the conftest savepoint pattern), with the same RLS tenant preset as production."""

    def __init__(self, db):
        super().__init__()
        self.db, self.results = db, []

    def submit(self, reservation, fn, *args):
        try:
            *head, _ = args
            self.results.append(fn(*head, lambda: Session(bind=self.db.connection(), join_transaction_mode="create_savepoint",
                                                          expire_on_commit=False)))
        finally:
            reservation.release()


@pytest.fixture(autouse=True)
def _inline_imports(db, monkeypatch):
    ex = InlineImportExecutor(db)
    monkeypatch.setattr(vex_executor_module, "executor", ex)
    return ex


def _privileges(db, role, table):
    return {p for p in PRIVS if db.execute(text("SELECT has_table_privilege(:r, :t, :p)"),
                                           {"r": role, "t": f"public.{table}", "p": p}).scalar()}


def _rejected(db, *rows, exc=IntegrityError):
    sp = db.begin_nested()
    try:
        with pytest.raises(exc):
            db.add_all(rows)
            db.flush()
    finally:
        sp.rollback()


def openvex(statements, *, doc_id="https://example.com/vex/p2b-1", version=1, author="Example Vendor", ts="2026-12-01T00:00:00Z"):
    return json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "@id": doc_id, "author": author, "timestamp": ts,
                       "version": version, "statements": statements}).encode()


def st(product, status="not_affected", vuln=CVE, **kw):
    body = {"vulnerability": {"name": vuln}, "products": [{"@id": product}], "status": status}
    if status == "not_affected":
        body.setdefault("justification", "vulnerable_code_not_present")
    if status == "affected":
        body["action_statement"] = "upgrade"
    return body | kw


# ---------------------------------------------------------------- fixtures

@pytest.fixture
def vex(db):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    router.include_router(auth_routes.router)
    mount_enabled_modules(router, get_settings().model_copy(update={
        "feature_sbom_enabled": True, "feature_sbom_vulnerabilities_enabled": True, "feature_sbom_vex_enabled": True}))
    app.include_router(router)

    def _override_get_db():
        yield db

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as c:
        yield c


@pytest.fixture
def people(db, vex, admin, analyst, viewer, project_a, project_b):
    return {name: _login(vex, user.email) for name, user in (("admin", admin), ("analyst", analyst), ("viewer", viewer))}


def sbom(vex, headers, project, *components):
    body = as_json(cyclonedx(serialNumber=f"urn:uuid:{uuid.uuid4()}", components=[
        {"type": "library", "bom-ref": f"c{i}", "name": n, "version": v, "purl": p} for i, (n, v, p) in enumerate(components)],
        dependencies=[]))
    r = vex.post("/api/v1/sbom/documents", params={"project_id": str(project.id)}, content=body, headers=headers)
    assert r.status_code == 201, r.text
    return uuid.UUID(r.json()["id"])


def upload(vex, headers, project, body: bytes, expect="completed"):
    """Phase 2 completion (F): uploads are asynchronous. 409/422 are answered at upload time; otherwise the upload is
    202 and the document - processed by the inline executor below - must reach the expected final import_status."""
    r = vex.post(f"{V}/documents", params={"project_id": str(project.id), "file_name": "vex.json"}, content=body,
                 headers=headers | {"content-type": "application/json"})
    if isinstance(expect, int):
        assert r.status_code == expect, r.text
        return r.json()
    assert r.status_code == 202 and r.json()["import_status"] == "queued", r.text
    doc = vex.get(f"{V}/documents/{r.json()['id']}", params={"project_id": str(project.id)}, headers=headers).json()
    assert doc["import_status"] == expect, doc
    return doc


def key_of(db, project, purl):
    return db.execute(text("SELECT identity_key FROM sbom_components WHERE project_id = :p AND purl = :u LIMIT 1"),
                      {"p": project.id, "u": purl}).scalar_one()


def audits(db, project, prefix="sbom.vex_"):
    return [r[0] for r in db.execute(text("SELECT event_type FROM audit_events WHERE project_id = :p AND event_type LIKE :e "
                                          "ORDER BY occurred_at, id"), {"p": project.id, "e": prefix + "%"})]


@pytest.fixture
def seeded(db, vex, people, project_a, project_b):
    """Project A: an SBOM with lodash and a CPE-only library; project B: lodash at the same version (isolation)."""
    sbom(vex, people["admin"], project_a, ("p2b-lodash", "4.17.20", LODASH), ("p2b-left-pad", "1.3.0", "pkg:npm/p2b-left-pad@1.3.0"))
    sbom(vex, people["admin"], project_b, ("p2b-lodash", "4.17.20", LODASH), ("p2b-only-b", "1.0.0", ONLY_B))
    # Identity keys are content-derived (the same PURL has the same key in every project); isolation comes from the
    # project_id on every row and query, so the cross-project checks use a component that only project B has.
    return {"key": key_of(db, project_a, LODASH), "key_b": key_of(db, project_b, ONLY_B),
            "pad": key_of(db, project_a, "pkg:npm/p2b-left-pad@1.3.0")}


# ---------------------------------------------------------------- schema and privileges

def test_vex_tables_have_the_tenant_policy_and_exact_grants(db):
    rows = {r.relname: r.relrowsecurity for r in db.execute(text("SELECT relname, relrowsecurity FROM pg_class WHERE relname = ANY(:t)"),
                                                            {"t": list(TABLES)})}
    assert rows == {t: True for t in TABLES}
    policies = db.execute(text("SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies WHERE tablename = ANY(:t)"),
                          {"t": list(TABLES)}).all()
    assert sorted(p.tablename for p in policies) == sorted(TABLES)
    for p in policies:
        assert p.policyname == "tenant_isolation" and p.cmd == "ALL"
        for expr in (p.qual, p.with_check):
            assert "app_current_scope() = 'tenant'" in expr and "app_current_org()" in expr and "projects" in expr
    for table in TABLES:
        assert _privileges(db, "vapt360_app", table) == APP_EXPECTED[table], table
        assert _privileges(db, "vapt360_worker", table) == set(), table
        assert _privileges(db, "public", table) == set(), table


def test_worker_role_cannot_read_vex_tables(db):
    for table in TABLES:
        with AsRole(db, role="vapt360_worker", org=None, scope="worker") as r:
            with pytest.raises(DBAPIError, match="permission denied"):
                r.db.execute(text(f"SELECT 1 FROM {table} LIMIT 1")).all()


# ---------------------------------------------------------------- the real import path

def test_upload_stores_parses_and_correlates_exactly(db, vex, people, project_a, seeded):
    body = openvex([st(LODASH), st("pkg:npm/p2b-lodash"), st("pkg:npm/p2b-absent@1.0.0", status="affected"),
                    st("pkg:npm/p2b-left-pad@1.3.0", status="fixed")])
    out = upload(vex, people["analyst"], project_a, body)
    assert out["provenance"] == "unverified" and out["import_status"] == "completed" and out["statement_count"] == 4
    assert out["correlation"] == {"resolved": 2, "unresolved": 1, "not_in_project": 1}
    doc = db.get(VexDocument, uuid.UUID(out["id"]))
    assert doc.content == body and doc.document_sha256 == hashlib.sha256(body).hexdigest()
    rows = {s.product_ref: (s.correlation_status, s.correlation_reason) for s in
            db.query(VexStatement).filter(VexStatement.document_id == doc.id)}
    assert rows == {LODASH: ("resolved", None), "pkg:npm/p2b-lodash": ("unresolved", "product_version_unspecified"),
                    "pkg:npm/p2b-absent@1.0.0": ("not_in_project", "component_not_in_project"),
                    "pkg:npm/p2b-left-pad@1.3.0": ("resolved", None)}
    links = db.execute(text("SELECT identity_key FROM vex_statement_components WHERE project_id = :p"), {"p": project_a.id}).scalars().all()
    assert sorted(links) == sorted([seeded["key"], seeded["pad"]])
    assert audits(db, project_a) == ["sbom.vex_upload_requested", "sbom.vex_validation_completed", "sbom.vex_statements_correlated",
                                     "sbom.vex_import_completed"]


def test_another_projects_inventory_never_correlates(db, vex, people, project_a, project_b, seeded):
    b = upload(vex, people["admin"], project_b, openvex([st(LODASH), st("pkg:npm/p2b-left-pad@1.3.0")]))
    assert b["correlation"] == {"resolved": 1, "not_in_project": 1}          # left-pad exists only in project A
    a = upload(vex, people["admin"], project_a, openvex([st(ONLY_B)], doc_id="https://example.com/vex/p2b-a"))
    assert a["correlation"] == {"not_in_project": 1}                         # and only-b only in project B
    links = db.execute(text("SELECT project_id, count(*) FROM vex_statement_components WHERE project_id IN (:a, :b) GROUP BY 1"),
                       {"a": project_a.id, "b": project_b.id}).all()
    assert dict(links) == {project_b.id: 1}
    listed = vex.get(f"{V}/statements", params={"project_id": str(project_a.id)}, headers=people["admin"]).json()
    assert [s["document_id"] for s in listed["items"]] == [a["id"]]


def test_duplicate_invalid_and_version_conflicts(db, vex, people, project_a, seeded):
    body = openvex([st(LODASH)])
    upload(vex, people["analyst"], project_a, body)
    dup = upload(vex, people["analyst"], project_a, body, expect=409)
    assert dup["detail"]["code"] == "duplicate_document"
    # Asynchronous import: these are found by the background validation and recorded on the document itself.
    same_version = upload(vex, people["analyst"], project_a, openvex([st(LODASH, status="fixed")]), expect="failed")
    assert same_version["error_code"] == "document_version_exists" and same_version["statement_count"] == 0
    bad = upload(vex, people["analyst"], project_a, b'{"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}', expect="failed")
    failed = db.get(VexDocument, uuid.UUID(bad["id"]))
    db.refresh(failed)
    assert failed.import_status == "failed" and failed.content is None and failed.validation_errors and failed.error_code
    assert db.execute(text("SELECT count(*) FROM vex_statements WHERE document_id = :d"), {"d": failed.id}).scalar() == 0
    assert audits(db, project_a).count("sbom.vex_import_rejected") == 3


def test_a_newer_version_supersedes_and_only_active_statements_apply(db, vex, people, project_a, seeded):
    v1 = upload(vex, people["analyst"], project_a, openvex([st(LODASH, status="affected")]))
    v2 = upload(vex, people["analyst"], project_a, openvex([st(LODASH, status="fixed")], version=2, ts="2026-12-02T00:00:00Z"))
    assert db.get(VexDocument, uuid.UUID(v1["id"])).lifecycle_status == "superseded"
    assert str(db.get(VexDocument, uuid.UUID(v1["id"])).superseded_by_id) == v2["id"]
    comp = vex.get(f"{V}/components/{seeded['key']}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert [p["vex_status"] for p in comp["pairs"]] == ["fixed"]
    assert "sbom.vex_document_superseded" in audits(db, project_a)


def test_withdrawal_removes_a_document_from_reconciliation(db, vex, people, project_a, seeded):
    d = upload(vex, people["analyst"], project_a, openvex([st(LODASH)]))
    r = vex.post(f"{V}/documents/{d['id']}/withdraw", params={"project_id": str(project_a.id)}, json={"reason": "vendor retracted"},
                 headers=people["analyst"])
    assert r.status_code == 200 and r.json()["lifecycle_status"] == "withdrawn" and r.json()["withdrawn_at"]
    again = vex.post(f"{V}/documents/{d['id']}/withdraw", params={"project_id": str(project_a.id)}, json={}, headers=people["analyst"])
    assert again.status_code == 409
    comp = vex.get(f"{V}/components/{seeded['key']}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert comp["pairs"] == []
    assert "sbom.vex_document_withdrawn" in audits(db, project_a)


def test_recorrelation_follows_the_current_inventory(db, vex, people, project_a, seeded):
    d = upload(vex, people["analyst"], project_a, openvex([st("pkg:npm/p2b-new@2.0.0")]))
    assert d["correlation"] == {"not_in_project": 1}
    status = vex.get(f"{V}/status", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert status["correlation_stale"] is False
    new = sbom(vex, people["admin"], project_a, ("p2b-new", "2.0.0", "pkg:npm/p2b-new@2.0.0"))
    # conftest runs the whole test in one transaction (one now()): place the later SBOM import after the correlation
    db.execute(text("UPDATE sbom_documents SET imported_at = now() + interval '1 minute' WHERE id = :d"), {"d": new})
    db.commit()
    status = vex.get(f"{V}/status", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert status["correlation_stale"] is True and status["signature_verification"] is False
    r = vex.post(f"{V}/documents/{d['id']}/correlate", params={"project_id": str(project_a.id)}, headers=people["analyst"])
    assert r.status_code == 200 and r.json()["correlation"] == {"resolved": 1}


def test_viewers_read_but_never_write(db, vex, people, project_a, seeded):
    d = upload(vex, people["analyst"], project_a, openvex([st(LODASH)]))
    h, p = people["viewer"], {"project_id": str(project_a.id)}
    assert vex.post(f"{V}/documents", params=p, content=openvex([st(LODASH)], version=5), headers=h | {"content-type": "application/json"}).status_code == 403
    assert vex.post(f"{V}/documents/{d['id']}/withdraw", params=p, json={}, headers=h).status_code == 403
    assert vex.post(f"{V}/decisions", params=p, json={"canonical_id": CVE, "identity_key": seeded["key"], "status": "affected"},
                    headers=h).status_code == 403
    for path in ("/documents", "/statements", "/reconciliation", "/overview", "/status", f"/documents/{d['id']}"):
        assert vex.get(V + path, params=p, headers=h).status_code == 200, path


# ---------------------------------------------------------------- reconciliation with Phase 2A results and analyst decisions

@pytest.fixture
def matched(db, project_a, seeded):
    record = _record(db, source="osv", source_id=GHSA)
    record.canonical_id = CVE
    db.add(VulnAlias(record_id=record.id, alias=CVE, alias_type="cve"))
    db.flush()
    analysis = _analysis(db, project_a)
    db.add(_result(analysis, seeded["key"]))
    db.flush()
    db.add(_match(analysis, seeded["key"], record, canonical_id=CVE))
    db.commit()
    return {"record": record, "analysis": analysis}


def test_reconciliation_pairs_vex_with_the_phase_2a_match(db, vex, people, project_a, seeded, matched):
    p = {"project_id": str(project_a.id)}
    before = vex.get(f"{V}/reconciliation", params=p, headers=people["viewer"]).json()
    item, = before["items"]
    assert (item["match_class"], item["vex_status"], item["effective_source"]) == ("confirmed", None, "none")
    upload(vex, people["analyst"], project_a, openvex([st(LODASH, vuln=GHSA)]))     # resolved through the catalogue alias
    item, = vex.get(f"{V}/reconciliation", params=p, headers=people["viewer"]).json()["items"]
    # M1: the statement is advisory until an analyst accepts it; the Phase 2A match is unchanged.
    assert (item["canonical_id"], item["match_class"], item["vex_status"], item["effective_source"], item["review_state"]) == \
        (CVE, "confirmed", "not_affected", "none", "awaiting_review")
    vuln = vex.get(f"{V}/vulnerabilities/{CVE}", params=p, headers=people["viewer"]).json()
    assert GHSA in vuln["intelligence"]["identifiers"].get("ghsa", [])


def test_conflicting_publishers_are_flagged_and_audited(db, vex, people, project_a, seeded, matched):
    upload(vex, people["analyst"], project_a, openvex([st(LODASH)], author="Vendor"))
    upload(vex, people["analyst"], project_a, openvex([st(LODASH, status="affected")], doc_id="https://example.org/third/1", author="Third party"))
    item, = vex.get(f"{V}/reconciliation", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()["items"]
    assert item["conflict"] and item["review_required"] and item["effective_status"] is None
    assert "sbom.vex_conflict_detected" in audits(db, project_a)


def test_decisions_have_history_optimistic_concurrency_and_reopen(db, vex, people, project_a, seeded, matched):
    p, h = {"project_id": str(project_a.id)}, people["analyst"]
    body = {"canonical_id": CVE, "identity_key": seeded["key"], "status": "not_affected", "justification": "component_not_present",
            "comment": "removed in build", "evidence_refs": ["https://example.com/build/1"]}
    created = vex.post(f"{V}/decisions", params=p, json=body, headers=h)
    assert created.status_code == 201, created.text
    did = created.json()["id"]
    assert vex.post(f"{V}/decisions", params=p, json=body, headers=h).status_code == 409                  # one per pair
    upd = vex.patch(f"{V}/decisions/{did}", params=p, json={"status": "affected", "remediation": "upgrade", "expected_version": 1}, headers=h)
    assert upd.status_code == 200 and upd.json()["version"] == 2
    stale = vex.patch(f"{V}/decisions/{did}", params=p, json={"status": "fixed", "expected_version": 1}, headers=h)
    assert stale.status_code == 409 and stale.json()["detail"] == "decision_changed"
    item, = vex.get(f"{V}/reconciliation", params=p, headers=people["viewer"]).json()["items"]
    assert (item["effective_status"], item["effective_source"]) == ("affected", "analyst")
    reopened = vex.post(f"{V}/decisions/{did}/reopen", params=p, json={"expected_version": 2, "comment": "new evidence"}, headers=h)
    assert reopened.status_code == 200 and reopened.json()["state"] == "reopened"
    assert vex.post(f"{V}/decisions/{did}/reopen", params=p, json={"expected_version": 3}, headers=h).status_code == 409
    hist = vex.get(f"{V}/decisions/{did}/history", params=p, headers=people["viewer"]).json()
    assert [(e["version"], e["action"]) for e in hist["events"]] == [(1, "created"), (2, "updated"), (3, "reopened")]
    item, = vex.get(f"{V}/reconciliation", params=p, headers=people["viewer"]).json()["items"]
    assert item["review_required"] and "decision_reopened" in item["review_reasons"]
    assert [e for e in audits(db, project_a) if "decision" in e] == ["sbom.vex_decision_created", "sbom.vex_decision_updated",
                                                                      "sbom.vex_decision_reopened"]


def test_a_decision_needs_a_component_of_the_project_and_an_applicable_statement(db, vex, people, project_a, seeded, matched):
    p, h = {"project_id": str(project_a.id)}, people["analyst"]
    foreign = vex.post(f"{V}/decisions", params=p, json={"canonical_id": CVE, "identity_key": seeded["key_b"], "status": "affected"}, headers=h)
    assert foreign.status_code == 404                     # project B's component identity is not part of project A
    other = upload(vex, people["analyst"], project_a, openvex([st("pkg:npm/p2b-left-pad@1.3.0")]))
    sid = db.execute(text("SELECT id FROM vex_statements WHERE document_id = :d"), {"d": other["id"]}).scalar()
    r = vex.post(f"{V}/decisions", params=p, json={"canonical_id": CVE, "identity_key": seeded["key"], "status": "not_affected",
                                                  "justification": "component_not_present", "statement_id": str(sid),
                                                  "statement_verdict": "accepted"}, headers=h)
    assert r.status_code == 422 and r.json()["detail"] == "statement_not_applicable"


# ---------------------------------------------------------------- trust policy (corrective task M1)

def _pair(vex, people, project, key, who="viewer"):
    body = vex.get(f"{V}/reconciliation", params={"project_id": str(project.id), "q": CVE}, headers=people[who]).json()
    return next(i for i in body["items"] if i["identity_key"] == key)


def test_an_unreviewed_statement_never_suppresses_and_acceptance_is_explicit_and_scoped(db, vex, people, project_a, seeded, matched):
    p, key = {"project_id": str(project_a.id)}, seeded["key"]
    match_before = db.execute(text("SELECT match_class, count(*) FROM sbom_component_vulnerability_matches WHERE project_id = :p "
                                   "GROUP BY 1"), {"p": project_a.id}).all()
    doc = upload(vex, people["analyst"], project_a, openvex([st(LODASH, vuln=GHSA)]))
    item = _pair(vex, people, project_a, key)
    assert (item["vex_status"], item["effective_status"], item["effective_source"], item["review_state"]) == \
        ("not_affected", None, "none", "awaiting_review")
    assert item["match_class"] == "confirmed" and item["statements"][0]["review"] == "unreviewed"
    sid = db.execute(text("SELECT id FROM vex_statements WHERE document_id = :d"), {"d": doc["id"]}).scalar()
    accept = {"canonical_id": CVE, "identity_key": key, "status": "not_affected", "justification": "vulnerable_code_not_present",
              "statement_id": str(sid), "statement_verdict": "accepted"}
    # Viewer can never accept; accepting with another status is refused; another project's component is not found.
    assert vex.post(f"{V}/decisions", params=p, json=accept, headers=people["viewer"]).status_code == 403
    mismatch = vex.post(f"{V}/decisions", params=p, json=accept | {"status": "fixed"}, headers=people["analyst"])
    assert mismatch.status_code == 422 and mismatch.json()["detail"] == "accepted_status_mismatch"
    assert vex.post(f"{V}/decisions", params=p, json=accept | {"identity_key": seeded["key_b"]}, headers=people["analyst"]).status_code == 404
    # The admin accepts it: only now is it the effective status, from the analyst decision.
    assert vex.post(f"{V}/decisions", params=p, json=accept, headers=people["admin"]).status_code == 201
    item = _pair(vex, people, project_a, key)
    assert (item["effective_status"], item["effective_source"], item["review_state"], item["review_required"]) == \
        ("not_affected", "analyst", "accepted", False)
    assert item["statements"][0]["review"] == "accepted"
    # A newer statement (imported later) makes the acceptance stale and no longer effective.
    newer = upload(vex, people["analyst"], project_a, openvex([st(LODASH, status="affected")], doc_id="https://example.org/other/1",
                                                            author="Other Publisher"))
    db.execute(text("UPDATE vex_documents SET created_at = now() + interval '1 minute' WHERE id = :d"), {"d": newer["id"]})
    db.commit()
    item = _pair(vex, people, project_a, key)
    assert (item["effective_status"], item["effective_source"], item["review_state"]) == (None, "none", "stale")
    assert "new_intelligence_after_decision" in item["review_reasons"] and item["conflict"]
    # Phase 2A results were never touched.
    assert db.execute(text("SELECT match_class, count(*) FROM sbom_component_vulnerability_matches WHERE project_id = :p "
                           "GROUP BY 1"), {"p": project_a.id}).all() == match_before


def test_a_rejected_statement_stays_listed_and_never_counts(db, vex, people, project_a, seeded, matched):
    p, key = {"project_id": str(project_a.id)}, seeded["key"]
    doc = upload(vex, people["analyst"], project_a, openvex([st(LODASH, vuln=GHSA)]))
    sid = db.execute(text("SELECT id FROM vex_statements WHERE document_id = :d"), {"d": doc["id"]}).scalar()
    r = vex.post(f"{V}/decisions", params=p, headers=people["analyst"],
                 json={"canonical_id": CVE, "identity_key": key, "status": "affected", "statement_id": str(sid), "statement_verdict": "rejected",
                       "comment": "the vulnerable function is called from checkout"})
    assert r.status_code == 201, r.text
    item = _pair(vex, people, project_a, key)
    assert (item["effective_status"], item["review_state"], item["statements"][0]["review"]) == ("affected", "rejected", "rejected")
    assert db.execute(text("SELECT count(*) FROM vex_statements WHERE id = :s"), {"s": sid}).scalar() == 1


# ---------------------------------------------------------------- bounded reconciliation (corrective task M2)

def _python_pairs(db, project, analysis):
    from app.modules.sbom_vex import repository as repo
    from app.modules.sbom_vex.reconciliation import reconcile
    _, matches, statements, decisions = repo.reconciliation_inputs(db, project.id, analysis=analysis)   # whole project: test only
    return {(r.canonical_id, r.identity_key): r for r in reconcile(matches, statements, decisions, analysis.completed_at if analysis else None)}


def test_sql_pair_summary_agrees_with_the_python_reconciler(db, vex, people, project_a, seeded, matched):
    """Parity of repository.pair_summaries() (SQL) with reconciliation.reconcile() on a mixed dataset: awaiting review,
    conflict, same-publisher supersession, accepted, rejected, stale (withdrawn accepted statement), reopened, analyst-only."""
    from app.modules.sbom_vex import repository as repo
    from app.modules.sbom_vulnerabilities import repository as analysis_repo
    p, key, pad = {"project_id": str(project_a.id)}, seeded["key"], seeded["pad"]
    # lodash: Vendor v1 (affected) superseded by Vendor v2 statement (not_affected) + a Third party (affected) -> conflict.
    upload(vex, people["analyst"], project_a, openvex([st(LODASH, status="affected")], doc_id="https://v.example/a", version=1, ts="2026-11-01T00:00:00Z"))
    # Same publisher, two active documents: only its newest statement counts (the other is superseded_by_newer).
    upload(vex, people["analyst"], project_a, openvex([st(LODASH)], doc_id="https://v.example/f", ts="2026-11-20T00:00:00Z"))
    upload(vex, people["analyst"], project_a, openvex([st(LODASH, vuln="CVE-2099-0007"), st("pkg:npm/p2b-left-pad@1.3.0", vuln="CVE-2099-0007")],
                                                      doc_id="https://v.example/b", author="Vendor B"))
    upload(vex, people["analyst"], project_a, openvex([st(LODASH, status="affected", vuln="CVE-2099-0007")], doc_id="https://t.example/c",
                                                      author="Third Party"))
    doc_d = upload(vex, people["analyst"], project_a, openvex([st("pkg:npm/p2b-left-pad@1.3.0", vuln="CVE-2099-0008", status="fixed")],
                                                              doc_id="https://v.example/d", author="Vendor D"))
    upload(vex, people["analyst"], project_a, openvex([st("pkg:npm/p2b-left-pad@1.3.0", vuln="CVE-2099-0009", status="under_investigation")],
                                                      doc_id="https://v.example/e", author="Vendor E"))
    sid = lambda vuln, k: db.execute(text("SELECT s.id FROM vex_statements s JOIN vex_statement_components l ON l.statement_id = s.id "  # noqa: E731
                                          "WHERE s.project_id = :p AND s.canonical_id = :v AND l.identity_key = :k LIMIT 1"),
                                     {"p": project_a.id, "v": vuln, "k": k}).scalar()
    h = people["analyst"]
    assert vex.post(f"{V}/decisions", params=p, headers=h, json={"canonical_id": "CVE-2099-0007", "identity_key": pad, "status": "not_affected",
              "justification": "vulnerable_code_not_present", "statement_id": str(sid("CVE-2099-0007", pad)), "statement_verdict": "accepted"}).status_code == 201
    assert vex.post(f"{V}/decisions", params=p, headers=h, json={"canonical_id": "CVE-2099-0008", "identity_key": pad, "status": "fixed",
              "statement_id": str(sid("CVE-2099-0008", pad)), "statement_verdict": "accepted"}).status_code == 201
    rej = vex.post(f"{V}/decisions", params=p, headers=h, json={"canonical_id": "CVE-2099-0009", "identity_key": pad, "status": "affected",
                   "statement_id": str(sid("CVE-2099-0009", pad)), "statement_verdict": "rejected", "comment": "reachable"})
    assert rej.status_code == 201
    only = vex.post(f"{V}/decisions", params=p, headers=h, json={"canonical_id": "CVE-2099-0011", "identity_key": key, "status": "affected"})
    reopened = vex.post(f"{V}/decisions/{only.json()['id']}/reopen", params=p, headers=h, json={"expected_version": 1})
    assert only.status_code == 201 and reopened.status_code == 200
    # The accepted CVE-2099-0008 statement's document is withdrawn -> that decision becomes stale.
    assert vex.post(f"{V}/documents/{doc_d['id']}/withdraw", params=p, headers=h, json={}).status_code == 200
    analysis = analysis_repo.latest_analysis(db, project_a.id, completed=True)
    sql = repo.pair_summaries(db, project_a.id, analysis)
    py = _python_pairs(db, project_a, analysis)
    assert set(sql) == set(py) and len(sql) >= 6
    ranks = {"confirmed": 0, "probable": 1, "insufficient_information": 2}
    for k, r in py.items():
        row = sql[k]
        assert (row["conflict"], row["vex_status"], row["effective_status"], row["effective_source"], row["review_state"],
                row["review_required"], row["best"], row["n_statements"]) == \
            (r.conflict, r.vex_status, r.effective_status, r.effective_source, r.review_state, r.review_required,
             ranks.get(r.match_class), len(r.statements)), k
    states = {sql[k]["review_state"] for k in sql}
    assert {"conflicting", "accepted", "rejected", "stale", "reopened"} <= states, states
    # Counts and paging agree with the per-pair results.
    counts = repo.pair_counts(db, project_a.id, analysis)
    assert counts["pairs"] == len(py) and counts["conflicts"] == sum(r.conflict for r in py.values())
    assert counts["review_required"] == sum(r.review_required for r in py.values())
    keys, total = repo.pair_page(db, project_a.id, analysis, limit=2, offset=0)
    expected = sorted(py.values(), key=lambda r: (not r.review_required, not r.conflict, r.canonical_id, r.identity_key))
    assert total == len(py) and keys == [(r.canonical_id, r.identity_key) for r in expected[:2]]


def test_reconciliation_of_5000_pairs_is_paged_in_postgresql(db, vex, people, project_a, monkeypatch):
    """M2: 5,000 synthetic statement/component pairs; every list/overview request reconciles at most one page in Python."""
    import time

    from sqlalchemy import insert

    from app.models.sbom_vex import VexStatementComponent
    from app.modules.sbom_vex import repository as repo
    doc = _doc(project_a, statement_count=5000, source_document_id="https://perf.example/1", author="Perf Vendor")
    db.add(doc)
    db.flush()
    n = 5000
    stmts = [{"id": uuid.uuid4(), "organization_id": project_a.organization_id, "project_id": project_a.id, "document_id": doc.id,
              "ordinal": i, "vulnerability_id": f"CVE-2099-{10000 + i}", "vulnerability_aliases": [], "canonical_id": f"CVE-2099-{10000 + i}",
              "vulnerability_resolution": "identifier", "product_ref": f"pkg:npm/perf-{i}@1.0.0", "status": "not_affected" if i % 10 else "affected",
              "status_source": "x", "justification": "vulnerable_code_not_present" if i % 10 else None, "responses": [],
              "correlation_status": "resolved", "source_statement": {}} for i in range(n)]
    db.execute(insert(VexStatement.__table__), stmts)
    db.execute(insert(VexStatementComponent.__table__), [
        {"id": uuid.uuid4(), "organization_id": project_a.organization_id, "project_id": project_a.id, "statement_id": s["id"],
         "identity_key": hashlib.sha256(f"perf-{i}".encode()).hexdigest(), "match_method": "purl"} for i, s in enumerate(stmts)])
    db.commit()
    seen: list[int] = []
    real = repo.reconciliation_inputs

    def spy(*a, **kw):
        seen.append(len(kw.get("pairs") or []) if kw.get("pairs") is not None else -1)
        return real(*a, **kw)
    monkeypatch.setattr(repo, "reconciliation_inputs", spy)
    p = {"project_id": str(project_a.id)}
    t0 = time.perf_counter()
    page = vex.get(f"{V}/reconciliation", params=p | {"limit": 50, "offset": 4950}, headers=people["admin"]).json()
    took_page = time.perf_counter() - t0
    assert page["total"] == n and len(page["items"]) == 50 and page["counts"]["awaiting_review"] == n
    assert all(i["effective_source"] == "none" and i["review_state"] == "awaiting_review" for i in page["items"])
    t0 = time.perf_counter()
    overview = vex.get(f"{V}/overview", params=p, headers=people["admin"]).json()
    took_overview = time.perf_counter() - t0
    assert overview["awaiting_review"] == n and overview["review_required"] == n and overview["components_by_status"] == {}
    filtered = vex.get(f"{V}/reconciliation", params=p | {"q": "CVE-2099-1000"}, headers=people["admin"]).json()
    assert filtered["total"] == 10                                                   # CVE-2099-10000..10009 (ILIKE, escaped)
    assert seen and all(0 <= x <= 50 for x in seen), seen                            # never the whole project
    print(f"\nM2 5,000 pairs: reconciliation page {took_page:.3f} s, overview {took_overview:.3f} s")


def test_pair_summary_sql_runs_under_rls(db, vex, people, project_a, seeded, tenant_b):
    from app.modules.sbom_vex import repository as repo
    upload(vex, people["analyst"], project_a, openvex([st(LODASH)]))
    with AsRole(db, org=project_a.organization_id) as r:
        assert repo.pair_counts(r.db, project_a.id, None)["pairs"] == 1
    with AsRole(db, org=tenant_b["org"].id) as r:
        assert repo.pair_counts(r.db, project_a.id, None)["pairs"] == 0                # another organisation sees nothing
    with AsRole(db, org=None, scope="platform") as r:
        assert repo.pair_counts(r.db, project_a.id, None)["pairs"] == 0


# ---------------------------------------------------------------- tenant isolation and append-only history


@pytest.fixture
def two_orgs(db, vex, people, project_a, seeded, tenant_b):
    upload(vex, people["admin"], project_a, openvex([st(LODASH)]))
    r = vex.post(f"{V}/decisions", params={"project_id": str(project_a.id)}, headers=people["admin"],
                 json={"canonical_id": CVE, "identity_key": seeded["key"], "status": "affected"})
    assert r.status_code == 201
    return {"org_a": project_a.organization_id, "org_b": tenant_b["org"].id, "project_b": tenant_b["project"],
            "decision": uuid.UUID(r.json()["id"])}


def test_other_organisations_and_non_tenant_scopes_see_nothing(db, two_orgs):
    with AsRole(db, org=two_orgs["org_b"]) as r:
        for table in TABLES:
            assert r.scalar(f"SELECT count(*) FROM {table}") == 0, table
    with AsRole(db, org=two_orgs["org_a"]) as r:
        for table in TABLES:
            assert r.scalar(f"SELECT count(*) FROM {table}") >= 1, table
    for scope in ("platform", "auth", "none", "worker"):
        with AsRole(db, org=None, scope=scope) as r:
            for table in TABLES:
                assert r.scalar(f"SELECT count(*) FROM {table}") == 0, (scope, table)


def test_a_tenant_cannot_write_into_another_organisation(db, two_orgs, project_a):
    for org, project in ((two_orgs["org_b"], two_orgs["project_b"].id), (two_orgs["org_a"], two_orgs["project_b"].id)):
        with AsRole(db, org=two_orgs["org_a"]) as r:
            with pytest.raises(DBAPIError, match="row-level security"):
                r.db.execute(text("INSERT INTO vex_decisions (organization_id, project_id, canonical_id, identity_key, status, state, "
                                  "evidence_refs, version) VALUES (:o, :p, 'CVE-2099-0002', :k, 'affected', 'decided', '[]', 1)"),
                             {"o": org, "p": project, "k": "f" * 64})


def test_documents_statements_decisions_and_history_cannot_be_deleted_and_history_is_append_only(db, two_orgs):
    with AsRole(db, org=two_orgs["org_a"]) as r:
        assert r.scalar("SELECT count(*) FROM vex_decision_events WHERE decision_id = :d", d=two_orgs["decision"]) == 1
    for sql in ("DELETE FROM vex_documents", "DELETE FROM vex_statements", "DELETE FROM vex_decisions", "DELETE FROM vex_decision_events",
                "UPDATE vex_decision_events SET comment = 'rewritten'", "TRUNCATE vex_decision_events"):
        with AsRole(db, org=two_orgs["org_a"]) as r:
            with pytest.raises(DBAPIError, match="permission denied"):
                r.db.execute(text(sql))


# ---------------------------------------------------------------- constraints

def _doc(project, **kw):
    base = dict(organization_id=project.organization_id, project_id=project.id, file_name="x.json", file_size=2,
                document_sha256=uuid.uuid4().hex * 2, import_status="completed", format="openvex", content=b"{}")
    return VexDocument(**(base | kw))


def test_document_constraints(db, project_a):
    _rejected(db, _doc(project_a, content=None))                                           # completed needs its content
    _rejected(db, _doc(project_a, import_status="failed"))                                 # failed keeps none
    _rejected(db, _doc(project_a, lifecycle_status="withdrawn"))                           # withdrawn needs withdrawn_at
    _rejected(db, _doc(project_a, provenance="verified"))                                  # never claimed
    same = uuid.uuid4().hex * 2
    db.add(_doc(project_a, document_sha256=same))
    db.flush()
    _rejected(db, _doc(project_a, document_sha256=same))                                   # duplicate completed bytes
    db.add(_doc(project_a, document_sha256=same, import_status="failed", content=None))   # a failed attempt is history, not a duplicate
    db.flush()


def test_statement_and_decision_constraints(db, project_a, project_b):
    d = _doc(project_a)
    db.add(d)
    db.flush()
    base = dict(organization_id=project_a.organization_id, project_id=project_a.id, document_id=d.id, vulnerability_id=CVE,
                vulnerability_aliases=[], canonical_id=CVE, vulnerability_resolution="identifier", product_ref=LODASH,
                status="affected", status_source="affected", responses=[], correlation_status="unresolved", source_statement={})
    _rejected(db, VexStatement(**(base | {"source_statement": {"x": "y" * MAX_SOURCE_STATEMENT_BYTES}}), ordinal=0))
    _rejected(db, VexStatement(**(base | {"project_id": project_b.id}), ordinal=0))         # document of another project
    _rejected(db, VexStatement(**(base | {"status": "exploitable"}), ordinal=0))           # not a VEX status
    dec = dict(organization_id=project_a.organization_id, project_id=project_a.id, canonical_id=CVE, identity_key="e" * 64,
               status="affected", state="decided", evidence_refs=[], version=1)
    first = VexDecision(**dec)
    db.add(first)
    db.flush()
    _rejected(db, VexDecision(**dec))                                                      # one decision per (vulnerability, component)
    ev = dict(organization_id=project_a.organization_id, project_id=project_a.id, decision_id=first.id, version=1, action="created",
              status="affected", state="decided", evidence_refs=[])
    db.add(VexDecisionEvent(**ev))
    db.flush()
    _rejected(db, VexDecisionEvent(**ev))                                                  # one event per version
