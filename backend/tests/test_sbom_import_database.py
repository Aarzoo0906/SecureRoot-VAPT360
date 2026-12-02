"""SBOM upload and ingestion against PostgreSQL (checkpoint 3B).

PREPARED, NOT YET RUN. Like every database-backed test this file goes through
tests/conftest.py, which migrates TEST_DATABASE_URL to head (a7c9e2f4b6d8).
Run it only against an approved disposable database (the checkpoint 2
procedure: TEST_DATABASE_URL pointed at a vapt360_test_* scratch database
for that process only), never against vapt360_test before the migration is
approved for it.

What only PostgreSQL can prove, and the in-memory doubles cannot:
* the psycopg unique-violation diagnostics really name the partial index
  (duplicate translation);
* the import is one real transaction (an injected failure leaves no rows);
* stored rows satisfy every CHECK / FK / unique constraint;
* row-level security and project membership hide other tenants' documents.
"""
from __future__ import annotations

import hashlib
import uuid

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from app.api.routes import auth as auth_routes
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.sbom import SbomComponent, SbomDependency, SbomDocument
from app.modules import mount_enabled_modules
from app.modules.sbom.repository import DuplicateDocument, SqlAlchemySbomRepository
from tests.conftest import STRONG_PASSWORD
from tests.sbom_parser_support import fixture_bytes
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1/sbom/documents"


@pytest.fixture
def sbom_client(db):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    router.include_router(auth_routes.router)       # platform login, for other-tenant tokens
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": True}))
    app.include_router(router)

    def _override_get_db():
        yield db

    app.dependency_overrides[get_db] = _override_get_db
    rate_limit.limiter.reset()
    with TestClient(app) as test_client:
        yield test_client


def _count(db, model, **where):
    stmt = select(func.count()).select_from(model)
    for key, value in where.items():
        stmt = stmt.where(getattr(model, key) == value)
    return db.scalar(stmt)


def _post(client, headers, project_id, content, **params):
    return client.post(API, params={"project_id": str(project_id), **params}, content=content, headers=headers)


def test_import_stores_document_components_and_dependencies(db, sbom_client, admin_headers, project_a):
    r = _post(sbom_client, admin_headers, project_a.id, fixture_bytes("spdx-2.3.json"), file_name="acme.spdx.json")
    assert r.status_code == 201, r.text
    doc_id = uuid.UUID(r.json()["id"])
    stored = db.get(SbomDocument, doc_id)
    assert stored.import_status == "completed" and stored.content == fixture_bytes("spdx-2.3.json")
    assert _count(db, SbomComponent, sbom_document_id=doc_id) == 4
    assert _count(db, SbomDependency, sbom_document_id=doc_id) == 7
    assert db.scalar(text("SELECT count(*) FROM audit_events WHERE event_type = 'sbom.imported' AND metadata->>'document_id' = :d"),
                     {"d": str(doc_id)}) == 1


def test_duplicate_and_failed_imports(db, sbom_client, admin_headers, project_a):
    content = fixture_bytes("cyclonedx-1.6.xml")
    assert _post(sbom_client, admin_headers, project_a.id, content).status_code == 201
    assert _post(sbom_client, admin_headers, project_a.id, content).status_code == 409
    failed = _post(sbom_client, admin_headers, project_a.id, b"not an sbom")
    assert failed.status_code == 422
    row = db.get(SbomDocument, uuid.UUID(failed.json()["detail"]["document_id"]))
    assert row.import_status == "failed" and db.scalar(select(SbomDocument.content).where(SbomDocument.id == row.id)) is None


def test_unique_index_violation_is_translated_to_a_duplicate(db, project_a, admin):
    content = fixture_bytes("cyclonedx-1.4.json")
    sha = hashlib.sha256(content).hexdigest()

    def row():
        return SbomDocument(id=uuid.uuid4(), project_id=project_a.id, file_name="x.json", file_size=len(content),
                            document_sha256=sha, content=content, original_format="cyclonedx", serialization="json",
                            specification_version="1.4", import_status="completed", validation_status="valid",
                            provenance={}, validation_errors=[], validation_warnings=[])
    repo = SqlAlchemySbomRepository(db)
    repo.add_document(row())
    repo.commit()
    with pytest.raises(DuplicateDocument):
        repo.add_document(row())
    repo.rollback()


def test_failure_after_children_leaves_nothing(db, sbom_client, admin_headers, project_a, monkeypatch):
    def boom(self, rows):
        raise RuntimeError("injected")
    monkeypatch.setattr(SqlAlchemySbomRepository, "insert_dependencies", boom)
    before = (_count(db, SbomDocument), _count(db, SbomComponent))
    with pytest.raises(RuntimeError):
        _post(sbom_client, admin_headers, project_a.id, fixture_bytes("cyclonedx-1.6.json"))
    assert (_count(db, SbomDocument), _count(db, SbomComponent)) == before


def test_viewer_downloads_and_other_tenants_see_nothing(db, sbom_client, viewer_headers, admin_headers, project_a, tenant_b):
    content = fixture_bytes("spdx-2.3.spdx")
    doc_id = _post(sbom_client, admin_headers, project_a.id, content).json()["id"]
    r = sbom_client.get(f"{API}/{doc_id}/download", headers=viewer_headers)
    assert r.status_code == 200 and r.content == content
    login = sbom_client.post("/api/v1/auth/login", json={"email": tenant_b["users"][UserRole.ADMIN].email,
                                                         "password": STRONG_PASSWORD})
    other = {"Authorization": f"Bearer {login.json()['access_token']}"}
    for path in ("", "/download", "/components", "/dependencies"):
        assert sbom_client.get(f"{API}/{doc_id}{path}", headers=other).status_code == 404
    assert _post(sbom_client, other, project_a.id, content).status_code == 404
