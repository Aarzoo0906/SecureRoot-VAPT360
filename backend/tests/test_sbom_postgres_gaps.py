"""SBOM PostgreSQL coverage gaps from checkpoint 3B.1 (checkpoint 3B.2).

DATABASE-BACKED: runs through tests/conftest.py, which migrates
TEST_DATABASE_URL to head. Run it only against an approved disposable
database, never against vapt360_test before the migration is approved there.

A. Truly concurrent duplicate imports: two independent sessions and
   transactions, running as the application role (vapt360_app) under row-level
   security, overlap at the INSERT that the partial unique index guards; the
   second INSERT is observed waiting on the first one's lock in pg_stat_activity
   before the first commits. Separately, two concurrent HTTP uploads through the
   real routes (pre-check + BoundedExecutor + unique index).
B. A successful CycloneDX JSON import, persisted state checked row by row.
C. Malformed documents that are detected as CycloneDX / SPDX: failed rows, no
   bytes, no children, audit, and resubmission.
D. Audit rows written by sbom.imported / import_failed / import_duplicate /
   downloaded contain no SBOM content (sentinel search over whole rows).
E. A user of the same organisation without membership of a project cannot
   reach its SBOM documents; organisation admins and members can.

A uses committed rows (independent transactions must see them); its fixture
deletes everything it created, audit rows included, with the test-only
superuser maintenance escape of the append-only audit trigger (the same
pattern as tests/test_worker_operational.py). B-E use the rolled-back `db`
transaction.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.orm import Session

from app.api.routes import auth as auth_routes
from app.core.config import get_settings
from app.db import rls
from app.db.session import get_db
from app.models.audit_event import AuditEvent
from app.models.client import Client
from app.models.enums import UserRole
from app.models.organization import Organization
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.sbom import SbomComponent, SbomDependency, SbomDocument
from app.models.user import User
from app.modules import mount_enabled_modules
from app.modules.sbom import service
from app.modules.sbom.repository import DuplicateDocument, SqlAlchemySbomRepository
from app.modules.sbom.validation.limits import DEFAULT_LIMITS
from app.services import auth_service
from tests.conftest import STRONG_PASSWORD, _login
from tests.sbom_parser_support import TAG_VALUE_HEADER, fixture_bytes
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole
from tests.test_sbom_import_database import sbom_client  # noqa: F401  (fixture)

API = "/api/v1/sbom/documents"
WAIT = 20.0        # seconds; every wait in the concurrency tests is bounded


def _sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _audit_rows(db, **where) -> list[dict]:
    """Whole audit rows (every column) as JSON text, for this test's project only."""
    clauses = " AND ".join(f"{k}::text = :{k}" for k in where)
    rows = db.execute(text(f"SELECT row_to_json(a)::text FROM audit_events a WHERE {clauses} ORDER BY occurred_at, id"), where)
    return [json.loads(r[0]) for r in rows]


# ======================================================================= A

@contextmanager
def _owner_mode():
    """Verification and cleanup run as the table owner, even while a test has
    switched the application sessions to vapt360_app (fixture teardown order
    cannot be relied on for this: conftest requests monkeypatch first)."""
    settings = get_settings()
    saved = settings.db_session_role
    settings.db_session_role = None
    try:
        yield
    finally:
        settings.db_session_role = saved


@pytest.fixture
def committed_tenant(test_engine):
    """A committed organisation with an Organisation Admin and one project."""
    tag = uuid.uuid4().hex[:10]
    ids = SimpleNamespace(org=None, user=None, client=None, project=None, email=f"race-{tag}@example.org")
    s = Session(bind=test_engine, expire_on_commit=False)
    try:
        org = Organization(name=f"SBOM race org {tag}", slug=f"sbom-race-{tag}")
        s.add(org)
        s.commit()
        ids.org = org.id
        user = auth_service.register_user(s, email=ids.email, full_name="SBOM Race Admin", password=STRONG_PASSWORD,
                                          role=UserRole.ADMIN, organization_id=org.id)
        s.commit()
        ids.user = user.id
        client_row = Client(name=f"SBOM race client {tag}", organization_id=org.id, created_by_id=user.id)
        s.add(client_row)
        s.commit()
        ids.client = client_row.id
        project = Project(client_id=client_row.id, name=f"SBOM race project {tag}", created_by_id=user.id)
        s.add(project)
        s.commit()
        ids.project = project.id
        yield ids
    finally:
        s.rollback()
        with _owner_mode():
            # Test-only cleanup of committed rows (append-only audit trigger: superuser maintenance escape).
            s.execute(text("SET LOCAL app.audit_maintenance = 'on'"))
            conditions = [AuditEvent.organization_id == ids.org] if ids.org else []
            if ids.user:
                conditions.append(AuditEvent.actor_id == ids.user)
            if conditions:
                s.execute(delete(AuditEvent).where(or_(*conditions)))
            if ids.client:
                s.execute(delete(Client).where(Client.id == ids.client))       # cascades project -> SBOM rows
            if ids.user:
                s.execute(delete(User).where(User.id == ids.user))
            if ids.org:
                s.execute(delete(Organization).where(Organization.id == ids.org))
            s.commit()
            leftovers = (s.scalar(select(func.count()).select_from(Organization).where(Organization.id == ids.org))
                         if ids.org else 0)
            s.close()
        assert leftovers == 0


@pytest.fixture
def as_application_role(monkeypatch):
    """Sessions of this test run as vapt360_app (SET LOCAL ROLE + tenant context per transaction)."""
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")


class _HookedRepository(SqlAlchemySbomRepository):
    """The real repository, with synchronisation points around the INSERT."""

    def __init__(self, db: Session, before=None, after=None) -> None:
        super().__init__(db)
        self.before, self.after = before, after

    def add_document(self, document):
        if self.before:
            self.before(self.db)
        super().add_document(document)
        if self.after:
            self.after(self.db)


def _tenant_session(test_engine, ids) -> Session:
    s = Session(bind=test_engine, autoflush=False, expire_on_commit=False)
    rls.set_context(s, organization_id=ids.org, scope="tenant")
    return s


def test_concurrent_duplicate_imports_in_independent_transactions(test_engine, committed_tenant, as_application_role):
    ids = committed_tenant
    content = fixture_bytes("cyclonedx-1.6.json")
    upload = service.UploadedFile(file_name="race.json", media_type="application/json", content=content, sha256=_sha(content))
    first_inserted, second_about_to_insert, second_waiting = threading.Event(), threading.Event(), threading.Event()
    second_pid: list[int] = []
    results: dict[str, object] = {}

    def first_after_insert(db):
        first_inserted.set()
        # Keep this transaction open (row inserted, not committed) until the
        # second INSERT is provably waiting on it.
        if not second_waiting.wait(WAIT):
            raise TimeoutError("the second transaction never blocked on the unique index")

    def second_before_insert(db):
        if not first_inserted.wait(WAIT):
            raise TimeoutError("the first transaction never inserted")
        db.execute(text("SET LOCAL lock_timeout = '30s'"))              # never wait forever
        second_pid.append(db.execute(text("SELECT pg_backend_pid()")).scalar())
        second_about_to_insert.set()

    def run(name, before, after):
        s = _tenant_session(test_engine, ids)
        try:
            user = s.get(User, ids.user)
            results[name] = service.parse_and_store(_HookedRepository(s, before, after), user=user, project_id=ids.project,
                                                    asset_id=None, upload=upload, limits=DEFAULT_LIMITS)
        except BaseException as exc:          # recorded and asserted below, never suppressed
            results[name] = exc
        finally:
            s.close()

    t1 = threading.Thread(target=run, args=("first", None, first_after_insert))
    t2 = threading.Thread(target=run, args=("second", second_before_insert, None))
    t1.start()
    t2.start()
    try:
        assert second_about_to_insert.wait(WAIT), "the second import never reached its INSERT"
        observed = None
        deadline = time.monotonic() + WAIT
        with test_engine.connect() as monitor:
            while time.monotonic() < deadline:
                observed = monitor.execute(text("SELECT wait_event_type, state, left(query, 40) FROM pg_stat_activity WHERE pid = :p"),
                                           {"p": second_pid[0]}).first()
                if observed is not None and observed[0] == "Lock":
                    break
                time.sleep(0.05)
        assert observed is not None and observed[0] == "Lock", f"second INSERT not waiting on a lock: {observed}"
    finally:
        second_waiting.set()                   # release the first transaction in every case
        t1.join(WAIT * 2)
        t2.join(WAIT * 2)
    assert not t1.is_alive() and not t2.is_alive(), "an import thread did not finish"

    winner, loser = results["first"], results["second"]
    assert isinstance(winner, service.ImportResult) and not winner.failed, winner
    assert isinstance(loser, DuplicateDocument), f"expected DuplicateDocument, got {loser!r}"

    # The route would now record the refusal; do exactly that in a new transaction.
    s = _tenant_session(test_engine, ids)
    try:
        service.record_duplicate(SqlAlchemySbomRepository(s), user=s.get(User, ids.user), project_id=ids.project,
                                 asset_id=None, upload=upload, existing_id=None)
    finally:
        s.close()

    with _owner_mode(), Session(bind=test_engine) as check:     # owner: sees everything, independent of RLS
        docs = check.scalars(select(SbomDocument).where(SbomDocument.project_id == ids.project)).all()
        assert [(d.document_sha256, d.import_status) for d in docs] == [(upload.sha256, "completed")]
        doc = docs[0]
        assert doc.id == winner.document.id and doc.component_count == 6 and doc.dependency_count == 6
        assert check.scalar(select(func.count()).select_from(SbomComponent).where(SbomComponent.project_id == ids.project)) == 6
        assert check.scalar(select(func.count()).select_from(SbomDependency).where(SbomDependency.project_id == ids.project)) == 6
        events = [e["event_type"] for e in _audit_rows(check, project_id=str(ids.project))]
        assert events.count("sbom.imported") == 1 and events.count("sbom.import_duplicate") == 1
        assert "sbom.import_failed" not in events


def _http_app(test_engine) -> FastAPI:
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    router.include_router(auth_routes.router)
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": True}))
    app.include_router(router)

    def per_request_session():          # like app.db.session.get_db: one independent session per request
        s = Session(bind=test_engine, autoflush=False, expire_on_commit=False)
        rls.set_context(s, organization_id=None, scope="auth")
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = per_request_session
    return app


def test_concurrent_http_uploads_of_the_same_document(test_engine, committed_tenant, as_application_role):
    """Two simultaneous requests through the real routes: exactly one 201 and one 409,
    whichever protection fires (route pre-check, or the unique index after the executor)."""
    ids = committed_tenant
    content = fixture_bytes("spdx-2.3.json")
    with TestClient(_http_app(test_engine)) as http:
        headers = _login(http, ids.email)
        barrier = threading.Barrier(2, timeout=WAIT)
        responses: list = []

        def post():
            barrier.wait()
            responses.append(http.post(API, params={"project_id": str(ids.project)}, content=content, headers=headers, timeout=60))

        threads = [threading.Thread(target=post) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(WAIT * 3)
        assert not any(t.is_alive() for t in threads)
    statuses = sorted(r.status_code for r in responses)
    assert statuses == [201, 409], [r.text[:200] for r in responses]
    conflict = next(r for r in responses if r.status_code == 409).json()["detail"]
    path = "route pre-check" if "existing_document_id" in conflict else "unique index after the executor"
    print(f"concurrent HTTP duplicate refused by: {path}")
    with _owner_mode(), Session(bind=test_engine) as check:
        assert check.scalar(select(func.count()).select_from(SbomDocument).where(SbomDocument.project_id == ids.project)) == 1
        assert check.scalar(select(func.count()).select_from(SbomComponent).where(SbomComponent.project_id == ids.project)) == 4
        events = [e["event_type"] for e in _audit_rows(check, project_id=str(ids.project))]
        assert events.count("sbom.imported") == 1 and events.count("sbom.import_duplicate") == 1


# ======================================================================= B

def test_cyclonedx_json_import_is_persisted_exactly(db, sbom_client, admin_headers, project_a):
    content = fixture_bytes("cyclonedx-1.6.json")
    r = sbom_client.post(API, params={"project_id": str(project_a.id), "file_name": "acme.cdx.json"}, content=content,
                         headers=admin_headers)
    assert r.status_code == 201, r.text
    doc_id = uuid.UUID(r.json()["id"])
    doc = db.get(SbomDocument, doc_id)
    stored = db.scalar(select(SbomDocument.content).where(SbomDocument.id == doc_id))
    assert stored == content and doc.document_sha256 == _sha(content) and doc.file_size == len(content)
    assert (doc.original_format, doc.serialization, doc.specification_version) == ("cyclonedx", "json", "1.6")
    assert (doc.import_status, doc.validation_status) == ("completed", "valid_with_warnings")
    assert doc.document_serial_number == "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" and doc.document_version == 2
    assert doc.source_created_at.isoformat() == "2024-05-01T10:00:00+00:00" and doc.file_name == "acme.cdx.json"
    assert doc.provenance["primary_component_reference"] == "acme-portal"

    components = db.scalars(select(SbomComponent).where(SbomComponent.sbom_document_id == doc_id).order_by(SbomComponent.ordinal)).all()
    assert [(c.ordinal, c.name) for c in components] == [(0, "acme-portal"), (1, "commons-text"), (2, "lodash"),
                                                         (3, "acme-ui"), (4, "acme-ui-icons"), (5, "zlib")]
    commons = components[1]
    assert commons.purl == "pkg:maven/org.apache.commons/commons-text@1.10.0?type=jar"
    assert commons.cpe.startswith("cpe:2.3:a:apache:commons_text") and commons.group_name == "org.apache.commons"
    assert [c["algorithm"] for c in commons.checksums] == ["SHA-1", "SHA-256"]
    assert commons.licenses == [{"kind": "id", "value": "Apache-2.0", "source": "declared"}]
    assert components[0].component_metadata["primary"] is True and components[5].source_reference is None
    assert all(len(c.identity_key) == 64 for c in components)

    by_ref = {c.source_reference: c.id for c in components if c.source_reference}
    deps = db.scalars(select(SbomDependency).where(SbomDependency.sbom_document_id == doc_id)).all()
    assert len(deps) == 6
    for d in deps:
        assert d.source_component_id == by_ref[d.source_reference]          # every CycloneDX source is a component
        if d.resolution_status == "resolved":
            assert d.target_component_id == by_ref[d.target_reference]
        else:
            assert d.resolution_status == "unresolved_target" and d.target_component_id is None
    kinds = {d.target_reference: d.dependency_metadata.get("target_kind") for d in deps if d.resolution_status != "resolved"}
    assert kinds == {"svc-auth": "service", "pkg:maven/org.apache.commons/commons-lang3@3.12.0": "unknown"}

    [event] = [e for e in _audit_rows(db, project_id=str(project_a.id)) if e["event_type"] == "sbom.imported"]
    assert event["metadata"]["document_id"] == str(doc_id) and event["metadata"]["component_count"] == 6
    assert event["metadata"]["sha256"] == _sha(content) and event["outcome"] == "success"


# ======================================================================= C

MALFORMED = {
    "cyclonedx-json": (json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                   "components": [{"type": "library", "bom-ref": "x", "version": "MALFORMED-SENTINEL-1"}]}).encode(),
                       ("cyclonedx", "json", "1.6"), "missing_field"),
    "cyclonedx-xml": (b'<?xml version="1.0" encoding="UTF-8"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">'
                      b'<dependencies><dependency><dependency ref="MALFORMED-SENTINEL-2"/></dependency></dependencies></bom>',
                      ("cyclonedx", "xml", "1.5"), "missing_field"),
    "spdx-tag-value": ((TAG_VALUE_HEADER + "PackageName: a\nSPDXID: SPDXRef-A\nPackageVersion: 1\n"
                        "PackageVersion: MALFORMED-SENTINEL-3\n").encode(), ("spdx", "tag_value", "2.3"), "duplicate_tag"),
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_malformed_but_detected_documents_are_failed_imports(db, sbom_client, admin_headers, project_a, case):
    content, detected, code = MALFORMED[case]
    sentinel = f"MALFORMED-SENTINEL-{sorted(MALFORMED).index(case) + 1}"
    assert sentinel.encode() in content

    def submit():
        r = sbom_client.post(API, params={"project_id": str(project_a.id)}, content=content, headers=admin_headers)
        assert r.status_code == 422, r.text
        assert sentinel not in r.text                       # no document content in the response
        return r.json()["detail"]

    first, second = submit(), submit()                      # failed imports never block a retry
    for detail in (first, second):
        assert (detail["detected_format"], detail["specification_version"]) == (detected[0], detected[2])
        assert detail["import_status"] == "failed" and detail["validation_status"] == "invalid"
        assert code in [e["code"] for e in detail["errors"]]
    assert first["document_id"] != second["document_id"]
    rows = db.scalars(select(SbomDocument).where(SbomDocument.project_id == project_a.id)).all()
    assert len(rows) == 2 and {r.document_sha256 for r in rows} == {_sha(content)}
    for row in rows:
        assert (row.original_format, row.serialization, row.specification_version) == detected
        assert (row.import_status, row.validation_status, row.component_count, row.dependency_count) == ("failed", "invalid", 0, 0)
        assert db.scalar(select(SbomDocument.content).where(SbomDocument.id == row.id)) is None
        assert code in [e["code"] for e in row.validation_errors]
        assert db.scalar(select(func.count()).select_from(SbomComponent).where(SbomComponent.sbom_document_id == row.id)) == 0
        assert db.scalar(select(func.count()).select_from(SbomDependency).where(SbomDependency.sbom_document_id == row.id)) == 0
    failures = [e for e in _audit_rows(db, project_id=str(project_a.id)) if e["event_type"] == "sbom.import_failed"]
    assert len(failures) == 2 and all(code in e["metadata"]["error_codes"] for e in failures)
    assert sentinel not in json.dumps(failures)


# ======================================================================= D

def test_audit_rows_contain_no_sbom_content(db, sbom_client, admin_headers, project_a, monkeypatch):
    sentinel = f"AUDIT-SENTINEL-{uuid.uuid4().hex}"
    secret_url = f"https://{sentinel.lower()}.internal.example.org/repo.git?token={sentinel}"
    document = json.loads(fixture_bytes("cyclonedx-1.4.json"))
    document["components"][0].update(description=f"description {sentinel}", properties=[{"name": "build:secret", "value": sentinel}],
                                      externalReferences=[{"type": "vcs", "url": secret_url}])
    document["components"][1]["name"] = f"name-{sentinel}"
    good = json.dumps(document).encode()
    bad = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                      "components": [{"type": "library", "description": sentinel}]}).encode()
    params = {"project_id": str(project_a.id), "file_name": f"{sentinel}.json"}

    created = sbom_client.post(API, params=params, content=good, headers=admin_headers)
    assert created.status_code == 201
    assert sbom_client.post(API, params=params, content=good, headers=admin_headers).status_code == 409
    assert sbom_client.get(f"{API}/{created.json()['id']}/download", headers=admin_headers).status_code == 200
    assert sbom_client.post(API, params=params, content=bad, headers=admin_headers).status_code == 422

    def crash(*_args, **_kwargs):
        raise RuntimeError(f"parser exploded while reading {sentinel} from {secret_url}")
    monkeypatch.setattr("app.modules.sbom.service.parse_sbom", crash)
    crashed = sbom_client.post(API, params=params, content=good + b" ", headers=admin_headers)
    assert crashed.status_code == 422 and sentinel not in crashed.text

    rows = _audit_rows(db, project_id=str(project_a.id))
    by_type: dict[str, list[dict]] = {}
    for row in rows:
        by_type.setdefault(row["event_type"], []).append(row)
    assert set(by_type) >= {"sbom.imported", "sbom.import_failed", "sbom.import_duplicate", "sbom.downloaded"}
    assert len(by_type["sbom.import_failed"]) == 2                # invalid document + parser crash
    whole = json.dumps(rows).lower()
    for forbidden in (sentinel.lower(), "internal.example.org", "bomformat", "\"components\"", "parser exploded",
                      "commons-text", "requests", "pkg:pypi"):
        assert forbidden not in whole, f"audit rows contain {forbidden!r}"
    imported = by_type["sbom.imported"][0]["metadata"]
    assert {"document_id", "sha256", "size_bytes", "component_count", "dependency_count", "format"} <= set(imported)
    assert imported["sha256"] == _sha(good) and imported["size_bytes"] == len(good)
    failed_codes = sorted(e["metadata"]["error_codes"] for e in by_type["sbom.import_failed"])
    assert any("parser_error" in c for c in failed_codes) and any("component_without_name" in c or "missing_field" in c for c in failed_codes)
    assert by_type["sbom.import_duplicate"][0]["metadata"]["sha256"] == _sha(good)
    assert by_type["sbom.downloaded"][0]["metadata"]["document_id"] == created.json()["id"]


# ======================================================================= E

def test_same_organisation_user_without_project_membership_is_denied(db, sbom_client, admin, admin_headers, analyst,
                                                                     analyst_headers, project_a, project_b, tenant_b):
    # analyst: member of project_a and project_b (fixture backfill). outsider: same organisation,
    # created afterwards, member of project_b only.
    outsider = auth_service.register_user(db, email="sbom-outsider@example.com", full_name="Same Org Outsider",
                                          password=STRONG_PASSWORD, role=UserRole.ANALYST, organization_id=admin.organization_id)
    db.add(ProjectMember(project_id=project_b.id, user_id=outsider.id, role="analyst", origin="manual"))
    db.commit()
    assert outsider.organization_id == analyst.organization_id == project_a.organization_id
    outsider_headers = _login(sbom_client, outsider.email)

    content = fixture_bytes("spdx-2.3.spdx")
    doc_id = sbom_client.post(API, params={"project_id": str(project_a.id)}, content=content, headers=admin_headers).json()["id"]
    doc_name = "acme-portal-3.2.0"

    denied = [sbom_client.get(API, params={"project_id": str(project_a.id)}, headers=outsider_headers)]
    denied += [sbom_client.get(f"{API}/{doc_id}{p}", headers=outsider_headers) for p in ("", "/download", "/components", "/dependencies")]
    denied.append(sbom_client.post(API, params={"project_id": str(project_a.id)}, content=fixture_bytes("spdx-2.2.json"),
                                   headers=outsider_headers))
    for r in denied:
        assert r.status_code == 404, (r.request.method, r.request.url.path, r.status_code)
        assert r.json()["detail"] in ("Project not found", "SBOM document not found")
        assert doc_id not in r.text and doc_name not in r.text
    assert db.scalar(select(func.count()).select_from(SbomDocument).where(SbomDocument.project_id == project_a.id)) == 1

    # Positive controls: the same user works on the project they belong to; a member and the
    # organisation admin (organisation-wide by design) read project_a.
    own = sbom_client.post(API, params={"project_id": str(project_b.id)}, content=fixture_bytes("spdx-2.2.json"), headers=outsider_headers)
    assert own.status_code == 201
    listed = sbom_client.get(API, params={"project_id": str(project_b.id)}, headers=outsider_headers).json()
    assert [i["id"] for i in listed["items"]] == [own.json()["id"]]
    assert sbom_client.get(f"{API}/{doc_id}/download", headers=analyst_headers).content == content
    assert sbom_client.get(f"{API}/{doc_id}", headers=admin_headers).status_code == 200

    # Row-level security is organisation-scoped: it shows the row to the same organisation's
    # tenant context and hides it from another organisation. Project membership is enforced by
    # the application's project access check (shown above), not by RLS.
    with AsRole(db, org=admin.organization_id) as r:
        assert r.scalar("SELECT count(*) FROM sbom_documents WHERE id = :d", d=doc_id) == 1
    with AsRole(db, org=tenant_b["org"].id) as r:
        assert r.scalar("SELECT count(*) FROM sbom_documents WHERE id = :d", d=doc_id) == 0
        assert r.scalar("SELECT count(*) FROM sbom_components WHERE sbom_document_id = :d", d=doc_id) == 0
