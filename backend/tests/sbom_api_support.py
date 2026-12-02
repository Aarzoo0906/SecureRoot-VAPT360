"""Database-free doubles for the SBOM API and ingestion tests (checkpoint 3B).

* `InMemorySbomRepository` implements app.modules.sbom.repository.SbomRepository
  with real transaction staging (nothing is visible before commit; rollback
  discards everything) and re-implements, in Python, the constraints of
  migration a7c9e2f4b6d8 that the import relies on: the document CHECKs, the
  partial unique index, component uniqueness and formats, the dependency
  composite foreign keys (same document), resolution consistency, no
  self-reference and the dependency unique key. A mapping defect therefore
  fails these tests instead of only failing later against PostgreSQL.
* `FakeAccess` mirrors app.api.access.ensure_project: organisation boundary
  first (404), then project membership (404), then project role (403).

Run with `pytest --noconftest`: nothing here connects to a database.
"""
from __future__ import annotations

import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Callable

from fastapi import APIRouter, FastAPI, HTTPException, status
from fastapi.testclient import TestClient

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.sbom import SbomComponent, SbomDependency, SbomDocument
from app.modules import mount_enabled_modules
from app.modules.sbom.repository import DuplicateDocument
from app.services.access_service import Need

_SHA = re.compile(r"^[0-9a-f]{64}$")
_CTYPE = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
_PURL = re.compile(r"^pkg:[!-~]+$")
_REL = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class ConstraintViolation(AssertionError):
    """What PostgreSQL would have refused (CHECK / FK / unique)."""


class InjectedFailure(RuntimeError):
    pass


def make_user(role: UserRole = UserRole.ANALYST, org: uuid.UUID | None = None) -> SimpleNamespace:
    return SimpleNamespace(id=uuid.uuid4(), role=role, organization_id=org or uuid.uuid4(), is_active=True,
                           email=f"{role.value}@example.org")


@dataclass
class World:
    org_a: uuid.UUID = field(default_factory=uuid.uuid4)
    org_b: uuid.UUID = field(default_factory=uuid.uuid4)
    projects: dict[uuid.UUID, SimpleNamespace] = field(default_factory=dict)
    assets: dict[uuid.UUID, SimpleNamespace] = field(default_factory=dict)
    members: dict[tuple[uuid.UUID, uuid.UUID], str] = field(default_factory=dict)   # (project, user) -> role

    def project(self, org: uuid.UUID) -> SimpleNamespace:
        p = SimpleNamespace(id=uuid.uuid4(), organization_id=org)
        self.projects[p.id] = p
        return p

    def asset(self, project: SimpleNamespace) -> SimpleNamespace:
        a = SimpleNamespace(id=uuid.uuid4(), project_id=project.id)
        self.assets[a.id] = a
        return a

    def join(self, project: SimpleNamespace, user: SimpleNamespace, role: str) -> None:
        self.members[(project.id, user.id)] = role


class FakeAccess:
    """Same decisions and answers as app.api.access.ensure_project."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.calls: list[tuple[uuid.UUID, Need]] = []

    def project(self, user, project_id, need, *, not_found="Project not found"):
        self.calls.append((project_id, need))
        project = self.world.projects.get(project_id)
        if project is None or user.role is UserRole.SUPER_ADMIN or project.organization_id != user.organization_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, not_found)
        if user.role is UserRole.ADMIN:
            return project
        role = self.world.members.get((project.id, user.id))
        if role is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, not_found)
        level = min({"viewer": Need.READ, "analyst": Need.WRITE}[role],
                    {UserRole.VIEWER: Need.READ, UserRole.ANALYST: Need.WRITE}[user.role])
        if level < need:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Your project role does not allow this action")
        return project

    def asset_in_project(self, project, asset_id):
        asset = self.world.assets.get(asset_id)
        if asset is None or asset.project_id != project.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")
        return asset


class InMemorySbomRepository:
    def __init__(self) -> None:
        self.documents: dict[uuid.UUID, SbomDocument] = {}
        self.components: list[dict[str, Any]] = []
        self.dependencies: list[dict[str, Any]] = []
        self.audits: list[dict[str, Any]] = []
        self._pending: dict[str, list[Any]] = {"documents": [], "components": [], "dependencies": [], "audits": []}
        self.fail_on: set[str] = set()
        self.before_add_document: Callable[[SbomDocument], None] | None = None   # simulate a concurrent commit
        self.commits = 0
        self.rollbacks = 0
        self.lock = threading.Lock()

    # ------------------------------------------------------------ helpers
    def _maybe_fail(self, step: str) -> None:
        if step in self.fail_on:
            raise InjectedFailure(step)

    def _all_documents(self) -> list[SbomDocument]:
        return list(self.documents.values()) + self._pending["documents"]

    def commit_concurrent_document(self, project_id: uuid.UUID, sha256: str) -> SbomDocument:
        """A document committed by another transaction (for race tests)."""
        doc = SbomDocument(id=uuid.uuid4(), project_id=project_id, document_sha256=sha256, import_status="completed",
                           validation_status="valid", file_name="other.json", file_size=1, content=b"x",
                           original_format="cyclonedx", serialization="json", specification_version="1.6")
        self.documents[doc.id] = doc
        return doc

    # ------------------------------------------------------------ SbomRepository
    def active_duplicate(self, project_id, sha256):
        for d in self.documents.values():
            if d.project_id == project_id and d.document_sha256 == sha256 and d.archived_at is None and d.import_status != "failed":
                return d.id
        return None

    def add_document(self, document: SbomDocument) -> None:
        self._maybe_fail("add_document")
        if self.before_add_document is not None:
            self.before_add_document(document)
        _check_document(document)
        if document.import_status != "failed" and document.archived_at is None:
            for other in self._all_documents():
                if (other.project_id == document.project_id and other.document_sha256 == document.document_sha256
                        and other.archived_at is None and other.import_status != "failed"):
                    raise DuplicateDocument()          # the partial unique index
        now = datetime.now(UTC)
        document.imported_at = document.imported_at or now
        document.created_at = document.created_at or now
        document.updated_at = document.updated_at or now
        self._pending["documents"].append(document)

    def insert_components(self, rows):
        self._maybe_fail("insert_components")
        docs = {d.id: d for d in self._all_documents()}
        seen_ordinals, seen_refs = set(), set()
        for r in rows:
            doc = docs.get(r["sbom_document_id"])
            if doc is None or doc.project_id != r["project_id"]:
                raise ConstraintViolation("component FK (sbom_document_id, project_id)")
            key_o, key_r = (r["sbom_document_id"], r["ordinal"]), (r["sbom_document_id"], r["source_reference"])
            if key_o in seen_ordinals or (r["source_reference"] is not None and key_r in seen_refs):
                raise ConstraintViolation("component unique key")
            seen_ordinals.add(key_o)
            seen_refs.add(key_r)
            if not _SHA.match(r["identity_key"]) or not r["name"].strip() or r["ordinal"] < 0:
                raise ConstraintViolation("component identity/name/ordinal")
            if r["component_type"] is not None and not _CTYPE.match(r["component_type"]):
                raise ConstraintViolation("component_type_format")
            if r["purl"] is not None and not _PURL.match(r["purl"]):
                raise ConstraintViolation("purl_format")
            for name in ("licenses", "checksums", "external_references"):
                if not isinstance(r[name], list):
                    raise ConstraintViolation(f"{name} must be a JSON array")
            if not isinstance(r["component_metadata"], dict):
                raise ConstraintViolation("component_metadata must be a JSON object")
        self._pending["components"].extend(dict(r) for r in rows)

    def insert_dependencies(self, rows):
        self._maybe_fail("insert_dependencies")
        components = {(c["id"], c["sbom_document_id"]) for c in self.components + self._pending["components"]}
        docs = {d.id: d for d in self._all_documents()}
        keys = set()
        for r in rows:
            doc = docs.get(r["sbom_document_id"])
            if doc is None or doc.project_id != r["project_id"]:
                raise ConstraintViolation("dependency FK (sbom_document_id, project_id)")
            for column in ("source_component_id", "target_component_id"):
                if r[column] is not None and (r[column], r["sbom_document_id"]) not in components:
                    raise ConstraintViolation(f"{column} must be a component of the same document")
            src, tgt, st = r["source_component_id"], r["target_component_id"], r["resolution_status"]
            expected = {(True, True): "resolved", (True, False): "unresolved_target", (False, True): "unresolved_source",
                        (False, False): "unresolved"}[(src is not None, tgt is not None)]
            if st != expected:
                raise ConstraintViolation("resolution_matches_components")
            if r["source_reference"] == r["target_reference"] or (src is not None and src == tgt):
                raise ConstraintViolation("no_self_reference")
            if not _REL.match(r["relationship_type"]):
                raise ConstraintViolation("relationship_type_format")
            key = (r["sbom_document_id"], r["source_reference"], r["target_reference"], r["relationship_type"])
            if key in keys:
                raise ConstraintViolation("dependency unique key")
            keys.add(key)
        self._pending["dependencies"].extend(dict(r) for r in rows)

    def record_audit(self, event_type, **kwargs):
        self._maybe_fail("record_audit")
        self._pending["audits"].append({"event_type": event_type, **kwargs})

    def commit(self):
        self._maybe_fail("commit")
        with self.lock:
            for d in self._pending["documents"]:
                self.documents[d.id] = d
            self.components.extend(self._pending["components"])
            self.dependencies.extend(self._pending["dependencies"])
            self.audits.extend(self._pending["audits"])
            self._pending = {k: [] for k in self._pending}
            self.commits += 1

    def rollback(self):
        self._pending = {k: [] for k in self._pending}
        self.rollbacks += 1

    def get_document(self, document_id):
        return self.documents.get(document_id)

    def document_content(self, document_id):
        d = self.documents.get(document_id)
        return d.content if d is not None else None

    def list_documents(self, project_id, *, asset_id, import_status, include_archived, limit, offset):
        rows = [d for d in self.documents.values() if d.project_id == project_id
                and (asset_id is None or d.asset_id == asset_id) and (import_status is None or d.import_status == import_status)
                and (include_archived or d.archived_at is None)]
        rows.sort(key=lambda d: (-d.imported_at.timestamp(), str(d.id)))
        return rows[offset:offset + limit], len(rows)

    def list_components(self, document_id, *, limit, offset):
        rows = sorted((c for c in self.components if c["sbom_document_id"] == document_id), key=lambda c: c["ordinal"])
        return [SbomComponent(**c) for c in rows[offset:offset + limit]], len(rows)

    def list_dependencies(self, document_id, *, resolution_status, limit, offset):
        rows = [d for d in self.dependencies if d["sbom_document_id"] == document_id
                and (resolution_status is None or d["resolution_status"] == resolution_status)]
        rows.sort(key=lambda d: (d["source_reference"], d["relationship_type"], d["target_reference"], str(d["id"])))
        return [SbomDependency(**d) for d in rows[offset:offset + limit]], len(rows)

    # ------------------------------------------------------------ inspection
    def audit_types(self) -> list[str]:
        return [a["event_type"] for a in self.audits]

    def children_of(self, document_id: uuid.UUID) -> tuple[list[dict], list[dict]]:
        return ([c for c in self.components if c["sbom_document_id"] == document_id],
                [d for d in self.dependencies if d["sbom_document_id"] == document_id])


def _check_document(d: SbomDocument) -> None:
    """The sbom_documents CHECK constraints."""
    if d.import_status not in ("pending", "completed", "failed"):
        raise ConstraintViolation("import_status_values")
    if d.validation_status not in ("not_validated", "valid", "valid_with_warnings", "invalid"):
        raise ConstraintViolation("validation_status_values")
    if d.original_format not in (None, "cyclonedx", "spdx") or d.serialization not in (None, "json", "xml", "tag_value", "yaml"):
        raise ConstraintViolation("format/serialization values")
    if not _SHA.match(d.document_sha256 or ""):
        raise ConstraintViolation("document_sha256_format")
    if d.content is not None and len(d.content) != d.file_size:
        raise ConstraintViolation("content_matches_file_size")
    if d.import_status == "failed" and (d.content is not None or d.component_count or d.dependency_count
                                        or d.validation_status not in ("not_validated", "invalid")):
        raise ConstraintViolation("failed_import_retains_no_content")
    if d.import_status == "completed" and (d.content is None or d.original_format is None or d.serialization is None
                                           or d.specification_version is None
                                           or d.validation_status not in ("valid", "valid_with_warnings")):
        raise ConstraintViolation("completed_import_is_complete")
    if not isinstance(d.validation_errors, list) or not isinstance(d.validation_warnings, list) or not isinstance(d.provenance, dict):
        raise ConstraintViolation("json_shapes")
    if len(d.file_name) > 200 or (d.media_type is not None and len(d.media_type) > 255):
        raise ConstraintViolation("column length")
    if d.specification_version is not None and len(d.specification_version) > 20:
        raise ConstraintViolation("specification_version length")


class ExplodingSession:
    """Stands in for get_db where a test must prove no database is used."""

    def __getattr__(self, name):
        raise AssertionError(f"database session used ({name})")


def build_client(repo: InMemorySbomRepository, access: FakeAccess, user: SimpleNamespace | None) -> TestClient:
    """An app with the SBOM module enabled; auth is the real role guard on a
    fake current user (or the real bearer check when user is None)."""
    from app.modules.sbom.routes import get_access, get_repository

    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": True}))
    app.include_router(router)
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_access] = lambda: access
    app.dependency_overrides[get_db] = lambda: ExplodingSession()
    if user is not None:
        app.dependency_overrides[get_current_user] = lambda: user
    return TestClient(app)
