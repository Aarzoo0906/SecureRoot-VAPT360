"""Phase 3 container image scanning on PostgreSQL (migration e5a7c9b1d3f4).

DATABASE-BACKED: run only through the guarded runner against an approved disposable database (conftest migrates
TEST_DATABASE_URL to head). Covers grants, RLS and constraints of the three tables, the worker's result record
(tag drift), job creation guards, the image asset type, the container API (registries, images, SBOM import,
export) and the end-to-end path image SBOM -> distribution package matching -> prioritised image vulnerabilities.
"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.db.session import get_db
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.container import ContainerImage, ContainerImageScanResult, ContainerRegistry
from app.models.enums import AssetType, ScanModule, ScanStatus, ScopeDecision
from app.models.sbom import SbomDocument
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.models.vulnerability import VulnAffectedPackage, VulnAlias, VulnSourceRecord
from app.scanners.schemas import AdapterResult, ContainerImageOutput, ExecutionStatus
from app.schemas.scope import ScopeEntryCreate
from app.services import container_registry_lookup, container_result_service, scope_service
from app.services.exceptions import ValidationFailed
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole

NOW = datetime.now(UTC)
D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
TABLES = ("container_registries", "container_image_scan_results", "container_images")
PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")


def sbom(*packages: tuple[str, str, str], serial: str | None = None) -> bytes:
    """A CycloneDX 1.6 document shaped like Syft's image output."""
    comps = [{"bom-ref": f"{purl}&package-id={i}", "type": "library", "name": name, "version": version, "purl": purl}
             for i, (name, version, purl) in enumerate(packages)]
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{serial or uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": "2026-12-04T10:00:00Z",
                     "tools": {"components": [{"type": "application", "author": "anchore", "name": "syft", "version": "1.57.2"}]},
                     "component": {"bom-ref": "image", "type": "container", "name": "ghcr.io/org/app", "version": D1}},
        "components": comps}).encode()


LIBSSL = ("libssl3", "3.0.11-1~deb12u2", "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl")
BASH = ("bash", "5.2.15-2+b2", "pkg:deb/debian/bash@5.2.15-2%2Bb2?arch=amd64&distro=debian-12")
MUSL = ("musl", "1.2.4-r2", "pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64&distro=alpine-3.19.1")


@pytest.fixture
def flags(monkeypatch):
    s = get_settings()
    for name, value in (("feature_sbom_enabled", True), ("feature_sbom_vulnerabilities_enabled", True),
                        ("feature_container_scanning_enabled", True), ("container_registry_allowlist", "ghcr.io,docker.io")):
        monkeypatch.setattr(s, name, value)
    return s


@pytest.fixture
def image(db, project_a) -> Asset:
    asset = Asset(project_id=project_a.id, name="app image", asset_type=AssetType.CONTAINER_IMAGE, target="ghcr.io/org/app:1.0")
    db.add(asset)
    db.commit()
    return asset


@pytest.fixture
def registry(db, admin) -> ContainerRegistry:
    row = ContainerRegistry(organization_id=admin.organization_id, name="GHCR", host="ghcr.io", auth_mode="anonymous",
                            is_enabled=True)
    db.add(row)
    db.commit()
    return row


def make_job(db, asset, status=ScanStatus.RUNNING) -> ScanJob:
    job = ScanJob(project_id=asset.project_id, asset_id=asset.id, module=ScanModule.CONTAINER, scanner="syft-image",
                  status=status)
    db.add(job)
    db.commit()
    return job


def output(digest=D1, content=None, *, pinned=False, tag="1.0") -> ContainerImageOutput:
    content = content or sbom(LIBSSL, BASH)
    return ContainerImageOutput(
        image_reference=f"ghcr.io/org/app:{tag}" + (f"@{digest}" if pinned else ""), registry_host="ghcr.io",
        repository="org/app", tag=tag, requested_digest=digest if pinned else None, resolved_digest=digest,
        index_digest=digest, manifest_digest="sha256:" + "3" * 64, config_digest="sha256:" + "4" * 64,
        manifest_media_type="application/vnd.oci.image.manifest.v1+json", platform="linux/amd64", layer_count=3,
        compressed_bytes=1000, uncompressed_bytes=5000, sbom_sha256=hashlib.sha256(content).hexdigest(), sbom=content)


def adapter_result(job, out) -> AdapterResult:
    return AdapterResult(job_id=job.id, scanner_id="syft-image", scanner_version="1.57.2", status=ExecutionStatus.SUCCEEDED,
                         started_at=NOW - timedelta(seconds=5), finished_at=NOW, container_image=out)


def record(db, asset, out) -> ContainerImageScanResult:
    job = make_job(db, asset)
    meta = container_result_service.record(db, job, adapter_result(job, out), worker_id="worker-test")
    db.commit()
    return db.get(ContainerImageScanResult, uuid.UUID(meta["image_scan_result_id"]))


def _privileges(db, role, table) -> set[str]:
    return {p for p in PRIVS if db.execute(text("SELECT has_table_privilege(:r, :t, :p)"),
                                           {"r": role, "t": f"public.{table}", "p": p}).scalar()}


# ---------------------------------------------------------------- schema, grants, RLS, constraints

def test_grants_are_least_privilege(db):
    assert {t: _privileges(db, "vapt360_app", t) for t in TABLES} == {
        "container_registries": {"SELECT", "INSERT", "UPDATE", "DELETE"},
        "container_image_scan_results": {"SELECT", "UPDATE"},
        "container_images": {"SELECT", "INSERT", "UPDATE"}}
    assert {t: _privileges(db, "vapt360_worker", t) for t in TABLES} == {
        "container_registries": {"SELECT"}, "container_image_scan_results": {"SELECT", "INSERT"}, "container_images": set()}
    # The worker still has nothing on SBOM or catalogue tables.
    for table in ("sbom_documents", "sbom_components", "vuln_source_records", "sbom_vulnerability_analyses"):
        assert _privileges(db, "vapt360_worker", table) == set()


def test_rls_is_enabled_with_tenant_policies(db):
    rows = db.execute(text("SELECT c.relname, c.relrowsecurity, (SELECT count(*) FROM pg_policies p WHERE p.tablename = c.relname "
                           "AND p.policyname = 'tenant_isolation') FROM pg_class c WHERE c.relname = ANY(:t)"),
                      {"t": list(TABLES)}).all()
    assert sorted(tuple(r) for r in rows) == sorted((t, True, 1) for t in TABLES)


def test_the_profile_is_seeded_disabled(db):
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "container-image-sbom"))
    assert (profile.module, profile.scanner_adapter, profile.is_enabled) == (ScanModule.CONTAINER, "syft-image", False)
    assert profile.config == {"max_duration_minutes": 30, "platform": "linux/amd64"}


def test_each_organisation_sees_only_its_own_container_rows(db, flags, image, registry, tenant_b):
    mine = record(db, image, output())
    b_asset = Asset(project_id=tenant_b["project"].id, name="b image", asset_type=AssetType.CONTAINER_IMAGE,
                    target="ghcr.io/b/app:1")
    db.add(b_asset)
    db.add(ContainerRegistry(organization_id=tenant_b["org"].id, name="B GHCR", host="ghcr.io", auth_mode="anonymous",
                             is_enabled=True))
    db.commit()
    theirs = record(db, b_asset, output(D2))
    org_a, org_b = registry.organization_id, tenant_b["org"].id
    for role in ("vapt360_app", "vapt360_worker"):
        with AsRole(db, role, org_a) as r:
            ids = {str(x) for x in r.db.execute(text("SELECT id FROM container_image_scan_results")).scalars()}
            assert str(mine.id) in ids and str(theirs.id) not in ids
            assert r.scalar("SELECT count(*) FROM container_registries WHERE organization_id = :o", o=org_b) == 0
        with AsRole(db, role, org_b) as r:
            assert r.scalar("SELECT count(*) FROM container_image_scan_results WHERE id = :i", i=mine.id) == 0
    for scope in ("none", "platform", "worker"):
        with AsRole(db, "vapt360_app", org_a, scope=scope) as r:
            assert r.scalar("SELECT count(*) FROM container_image_scan_results") == 0


def test_the_worker_role_can_only_insert_results_in_its_own_tenant(db, flags, image, registry, tenant_b):
    row = record(db, image, output())
    org_a = registry.organization_id
    with AsRole(db, "vapt360_worker", org_a) as r:
        for sql in ("UPDATE container_image_scan_results SET import_status = 'failed'",
                    "DELETE FROM container_image_scan_results", "SELECT count(*) FROM container_images",
                    "UPDATE container_registries SET is_enabled = false"):
            sp = r.db.begin_nested()
            with pytest.raises(DBAPIError):
                r.db.execute(text(sql))
            sp.rollback()
    with AsRole(db, "vapt360_worker", tenant_b["org"].id) as r:      # another organisation's project: WITH CHECK refuses
        # Explicit values naming org A's project while the session is org B's: RLS WITH CHECK refuses the row.
        assert r.scalar("SELECT count(*) FROM container_image_scan_results WHERE id = :i", i=row.id) == 0
        sp = r.db.begin_nested()
        with pytest.raises(DBAPIError, match="row-level security"):
            r.db.execute(text(
                "INSERT INTO container_image_scan_results (organization_id, project_id, asset_id, scan_job_id, image_reference, "
                "registry_host, repository, resolved_digest, manifest_digest, config_digest, manifest_media_type, platform, "
                "layer_count, compressed_bytes, uncompressed_bytes, scanner, sbom_format, sbom_sha256, sbom_size, sbom_content, "
                "import_status) VALUES (:o, :p, :a, :j, 'ghcr.io/org/app:1.0', 'ghcr.io', 'org/app', :d, :d, :d, 'x', "
                "'linux/amd64', 1, 1, 1, 'syft-image', 'cyclonedx-json', :s, 1, 'x'::bytea, 'pending')"),
                {"o": row.organization_id, "p": row.project_id, "a": row.asset_id, "j": row.scan_job_id, "d": D2, "s": "c" * 64})
        sp.rollback()
    with AsRole(db, "vapt360_app", org_a) as r:                     # the application never inserts scan results
        sp = r.db.begin_nested()
        with pytest.raises(DBAPIError):
            r.db.execute(text("INSERT INTO container_image_scan_results (organization_id) VALUES (:o)"), {"o": org_a})
        sp.rollback()


@pytest.mark.parametrize("change", [
    {"requested_digest": D2},                                    # a pinned digest must equal the resolved one
    {"resolved_digest": "sha256:XYZ"}, {"platform": "linux/s390x"}, {"import_status": "imported"},
    {"sbom_size": 1}, {"layer_count": 0}, {"import_error_code": "Bad Code!"},
])
def test_result_constraints(db, flags, image, change):
    job = make_job(db, image)
    content = sbom(LIBSSL)
    values = dict(organization_id=None, project_id=image.project_id,
                  asset_id=image.id, scan_job_id=job.id, image_reference=image.target, registry_host="ghcr.io",
                  repository="org/app", resolved_digest=D1, manifest_digest=D1, config_digest=D1,
                  manifest_media_type="x", platform="linux/amd64", layer_count=1, compressed_bytes=1, uncompressed_bytes=1,
                  scanner="syft-image", sbom_sha256="a" * 64, sbom_size=len(content), sbom_content=content,
                  import_status="pending")
    values["organization_id"] = db.execute(text("SELECT organization_id FROM projects WHERE id = :p"),
                                           {"p": image.project_id}).scalar()
    sp = db.begin_nested()
    with pytest.raises(IntegrityError):
        db.add(ContainerImageScanResult(**(values | change)))
        db.flush()
    sp.rollback()


def test_registry_constraints(db, admin):
    for bad in ({"auth_mode": "secret_ref", "credential_ref": None}, {"auth_mode": "anonymous", "credential_ref": "x"},
                {"auth_mode": "secret_ref", "credential_ref": "../etc"}, {"host": "Bad Host"}, {"auth_mode": "password"}):
        sp = db.begin_nested()
        with pytest.raises(IntegrityError):
            db.add(ContainerRegistry(**({"organization_id": admin.organization_id, "name": "r", "host": "ghcr.io",
                                         "auth_mode": "anonymous", "credential_ref": None, "is_enabled": True} | bad)))
            db.flush()
        sp.rollback()


# ---------------------------------------------------------------- worker record, registry lookup, job creation

def test_the_worker_record_stores_the_sbom_and_audits_tag_drift(db, flags, image, registry):
    first = record(db, image, output(D1, sbom(LIBSSL)))
    assert (first.import_status, first.resolved_digest, first.sbom_size) == ("pending", D1, len(first.sbom_content))
    record(db, image, output(D1, sbom(LIBSSL)))                         # same digest again: no drift
    record(db, image, output(D2, sbom(BASH)))                           # the tag moved
    events = db.execute(select(AuditEvent.event_type, AuditEvent.metadata_).where(AuditEvent.asset_id == image.id)
                        .order_by(AuditEvent.occurred_at)).all()
    types = [e[0] for e in events]
    assert types.count("container.image_scanned") == 3 and types.count("container.tag_digest_changed") == 1
    drift = next(e[1] for e in events if e[0] == "container.tag_digest_changed")
    assert (drift["previous_digest"], drift["current_digest"]) == (D1, D2)
    assert all("sbom" not in json.dumps(e[1]).replace("sbom_sha256", "").replace("sbom_bytes", "") for e in events)


def test_a_pinned_digest_never_reports_drift(db, flags, image, registry):
    record(db, image, output(D1, pinned=True))
    record(db, image, output(D2, pinned=True))
    assert db.execute(text("SELECT count(*) FROM audit_events WHERE asset_id = :a AND event_type = 'container.tag_digest_changed'"),
                      {"a": image.id}).scalar() == 0


def test_registry_lookup_and_job_creation_guards(db, flags, image, registry, admin, authorization, monkeypatch):
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    assert container_registry_lookup.registry_for_asset(db, image).id == registry.id
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "container-image-sbom"))
    profile.is_enabled = True
    db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=image.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    data = ScanJobCreate(asset_id=image.id, profile_id=profile.id)
    registry.is_enabled = False
    db.commit()
    assert container_registry_lookup.registry_for_asset(db, image) is None
    with pytest.raises(ValidationFailed, match="not registered and enabled"):
        scan_job_service.create_scan_job(db, image.project_id, data, admin)
    registry.is_enabled = True
    db.commit()
    monkeypatch.setattr(flags, "container_registry_allowlist", "docker.io")
    with pytest.raises(ValidationFailed, match="operator allowlist"):
        scan_job_service.create_scan_job(db, image.project_id, data, admin)
    monkeypatch.setattr(flags, "container_registry_allowlist", "ghcr.io")
    monkeypatch.setattr(flags, "feature_container_scanning_enabled", False)
    with pytest.raises(ValidationFailed, match="disabled"):
        scan_job_service.create_scan_job(db, image.project_id, data, admin)
    monkeypatch.setattr(flags, "feature_container_scanning_enabled", True)
    job = scan_job_service.create_scan_job(db, image.project_id, data, admin)
    assert (job.module, job.scanner, job.status, job.config["platform"]) == (
        ScanModule.CONTAINER, "syft-image", ScanStatus.QUEUED, "linux/amd64")


def test_container_image_assets_need_the_feature(client, admin_headers, project_a, flags, monkeypatch):
    url = f"/api/v1/projects/{project_a.id}/assets"
    body = {"name": "img", "asset_type": "container_image", "target": "GHCR.io/Org/App:1"}
    assert client.post(url, json=body, headers=admin_headers).status_code == 422          # uppercase repository refused
    body["target"] = "ghcr.io/org/app:1"
    monkeypatch.setattr(flags, "feature_container_scanning_enabled", False)
    assert client.post(url, json=body, headers=admin_headers).status_code == 422
    monkeypatch.setattr(flags, "feature_container_scanning_enabled", True)
    created = client.post(url, json=body, headers=admin_headers)
    assert created.status_code == 201 and created.json()["target"] == "ghcr.io/org/app:1"
    bad = client.post(url, json={**body, "target": "https://ghcr.io/org/app:1"}, headers=admin_headers)
    assert bad.status_code == 422


# ---------------------------------------------------------------- API

@pytest.fixture
def capi(db, flags):
    from app.modules.container.routes import router
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    state = {"user": None}
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: state["user"]
    with TestClient(app) as c:
        c.state = state
        yield c


def as_user(capi, user):
    capi.state["user"] = user
    return capi


def test_registry_administration(capi, db, admin, analyst, viewer, tenant_b):
    from app.models.enums import UserRole
    c = as_user(capi, admin)
    created = c.post("/api/v1/container/registries", json={"name": "GitHub", "host": "GHCR.IO", "auth_mode": "secret_ref",
                                                           "credential_ref": "ghcr-acme"})
    assert created.status_code == 201, created.text
    reg = created.json()
    assert (reg["host"], reg["operator_allowed"], reg["credential_ref"]) == ("ghcr.io", True, "ghcr-acme")
    assert c.post("/api/v1/container/registries", json={"name": "x", "host": "ghcr.io"}).status_code == 409
    assert c.post("/api/v1/container/registries", json={"name": "x", "host": "quay.io"}).json()["detail"] == \
        "registry_not_allowed_by_operator"
    for body in ({"name": "x", "host": "10.1.1.1"}, {"name": "x", "host": "ghcr.io", "password": "p"},
                 {"name": "x", "host": "docker.io", "auth_mode": "secret_ref", "credential_ref": "Bad Ref"}):
        assert c.post("/api/v1/container/registries", json=body).status_code == 422
    patched = c.patch(f"/api/v1/container/registries/{reg['id']}", json={"auth_mode": "anonymous", "is_enabled": False})
    assert patched.status_code == 200 and (patched.json()["credential_ref"], patched.json()["is_enabled"]) == (None, False)
    assert as_user(capi, viewer).get("/api/v1/container/registries").status_code == 200
    assert as_user(capi, analyst).post("/api/v1/container/registries", json={"name": "x", "host": "docker.io"}).status_code == 403
    other = as_user(capi, tenant_b["users"][UserRole.ADMIN])
    assert other.get("/api/v1/container/registries").json() == []
    assert other.patch(f"/api/v1/container/registries/{reg['id']}", json={"is_enabled": True}).status_code == 404
    assert other.delete(f"/api/v1/container/registries/{reg['id']}").status_code == 404
    assert as_user(capi, admin).delete(f"/api/v1/container/registries/{reg['id']}").status_code == 204
    events = db.execute(text("SELECT event_type FROM audit_events WHERE event_type LIKE 'container.registry_%' "
                             "ORDER BY occurred_at")).scalars().all()
    assert events == ["container.registry_created", "container.registry_updated", "container.registry_deleted"]


def test_image_views_import_and_rescan(capi, db, admin, analyst, viewer, image, registry, project_a, project_b):
    first = record(db, image, output(D1, sbom(LIBSSL, BASH)))
    c = as_user(capi, viewer)
    listed = c.get("/api/v1/container/images", params={"project_id": str(project_a.id)}).json()
    (item,) = listed["items"]
    assert (item["registry_status"], item["latest_result"]["import_status"], item["current_digest"]) == ("ok", "pending", None)
    # Viewers read but cannot import; foreign projects are invisible.
    assert c.post(f"/api/v1/container/scan-results/{first.id}/import", params={"project_id": str(project_a.id)}).status_code == 403
    c = as_user(capi, analyst)
    assert c.post(f"/api/v1/container/scan-results/{first.id}/import",
                  params={"project_id": str(project_b.id), "analyse": "false"}).status_code == 404
    done = c.post(f"/api/v1/container/scan-results/{first.id}/import", params={"project_id": str(project_a.id), "analyse": "false"})
    assert done.status_code == 200, done.text
    body = done.json()
    doc = db.get(SbomDocument, uuid.UUID(body["document_id"]))
    # Phase 1 counts the image itself (metadata.component) as a component: 2 packages + 1 image.
    assert (doc.asset_id, doc.component_count, doc.import_status) == (image.id, 3, "completed")
    db.refresh(first)
    assert (first.import_status, first.sbom_content, first.sbom_document_id) == ("imported", None, doc.id)
    again = c.post(f"/api/v1/container/scan-results/{first.id}/import", params={"project_id": str(project_a.id), "analyse": "false"})
    assert again.status_code == 200 and again.json()["document_id"] == body["document_id"]          # idempotent
    # A rescan to another digest replaces the image's active SBOM (the old one is archived, not deleted).
    second = record(db, image, output(D2, sbom(LIBSSL, BASH, MUSL)))
    moved = c.post(f"/api/v1/container/scan-results/{second.id}/import", params={"project_id": str(project_a.id), "analyse": "false"})
    assert moved.json()["archived_document_ids"] == [body["document_id"]]
    db.refresh(doc)
    assert doc.archived_at is not None
    detail = c.get(f"/api/v1/container/images/{image.id}", params={"project_id": str(project_a.id)}).json()
    assert detail["current_digest"] == D2 and detail["component_count"] == 4
    assert [r["digest_changed"] for r in detail["results"]] == [True, False]
    assert [(d["digest"], d["current"]) for d in detail["digests"]] == [(D2, True), (D1, False)]
    assert "sbom_content" not in json.dumps(detail) and "sbom\"" not in json.dumps(detail)
    assert c.get(f"/api/v1/container/images/{image.id}", params={"project_id": str(project_b.id)}).status_code == 404


def test_cont1_an_older_result_imported_later_never_replaces_the_newer_sbom(capi, db, analyst, image, registry, project_a):
    """CONT-1 (2026-12-09): import order must not decide which SBOM is current; result age (created_at) does."""
    older = record(db, image, output(D1, sbom(LIBSSL, BASH)))
    newer = record(db, image, output(D2, sbom(LIBSSL, BASH, MUSL)))
    assert older.created_at < newer.created_at                     # clock_timestamp(): ordered within one transaction
    c = as_user(capi, analyst)
    params = {"project_id": str(project_a.id), "analyse": "false"}
    first = c.post(f"/api/v1/container/scan-results/{newer.id}/import", params=params)
    assert first.status_code == 200, first.text
    newer_doc = uuid.UUID(first.json()["document_id"])
    late = c.post(f"/api/v1/container/scan-results/{older.id}/import", params=params)
    assert late.status_code == 200, late.text
    older_doc = uuid.UUID(late.json()["document_id"])
    assert late.json()["archived_document_ids"] == [str(older_doc)]           # only its own SBOM, as history
    assert db.get(SbomDocument, newer_doc).archived_at is None                 # the newer SBOM stays active
    assert db.get(SbomDocument, older_doc).archived_at is not None
    detail = c.get(f"/api/v1/container/images/{image.id}", params={"project_id": str(project_a.id)}).json()
    assert detail["current_digest"] == D2 and detail["component_count"] == 4
    current = db.scalar(select(ContainerImage).where(ContainerImage.asset_id == image.id, ContainerImage.digest == D2))
    assert current.last_scan_result_id == newer.id and current.last_seen_at == newer.created_at   # never backwards
    events = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "container.sbom_imported",
                                                 AuditEvent.asset_id == image.id)).all()
    assert any((e.metadata_ or {}).get("superseded_by_newer_result") is True for e in events)


def _images(db, project, n, prefix="bulk"):
    assets = [Asset(project_id=project.id, name=f"{prefix} image {i:03d}", asset_type=AssetType.CONTAINER_IMAGE,
                    target=f"docker.io/library/{prefix}-{i:03d}:1", criticality=("high" if i % 3 == 0 else "low"))
              for i in range(n)]
    db.add_all(assets)
    db.flush()
    return assets


def _statements(db):
    from sqlalchemy import event
    seen = []
    listener = lambda *a, **k: seen.append(a[2])  # noqa: E731  (conn, cursor, statement, ...)
    event.listen(db.get_bind(), "before_cursor_execute", listener)
    return seen, lambda: event.remove(db.get_bind(), "before_cursor_execute", listener)


def test_the_image_list_is_bounded_batched_filtered_and_sorted(capi, db, admin, analyst, viewer, image, registry, project_a,
                                                               project_b, tenant_b):
    """D-08: pages of at most 100 images; a fixed number of queries per page whatever its size; search (literal),
    scan-state and criticality filters; sorting; per-image active finding counts; project and tenant isolation."""
    from app.models.enums import FindingStatus, Severity, UserRole
    from tests.test_finding_models import make_finding, make_job
    bulk = _images(db, project_a, 120)
    record(db, image, output(D1, sbom(LIBSSL)))
    db.add(ContainerImage(organization_id=project_a.organization_id, project_id=project_a.id, asset_id=bulk[7].id,
                          registry_host="docker.io", repository="library/bulk-007", tag="1", digest=D2, platform="linux/amd64"))
    job = make_job(db, bulk[5])
    for rule, severity, status in (("r1", Severity.CRITICAL, FindingStatus.OPEN), ("r2", Severity.HIGH, FindingStatus.CONFIRMED),
                                   ("r3", Severity.LOW, FindingStatus.RESOLVED)):         # resolved is not active
        make_finding(db, bulk[5], job, rule=rule, severity=severity, status=status,
                     resolved_at=NOW if status is FindingStatus.RESOLVED else None)
    other = _images(db, project_b, 2, prefix="other")
    db.commit()
    c = as_user(capi, viewer)
    get = lambda **p: c.get("/api/v1/container/images", params={"project_id": str(project_a.id), **p})  # noqa: E731

    first = get().json()
    assert (first["total"], first["limit"], first["offset"], len(first["items"])) == (121, 50, 0, 50)
    assert get(limit=101).status_code == 422 and get(limit=0).status_code == 422
    names = [i["name"] for i in first["items"]]
    assert names == sorted(names, key=str.lower) and not {o.name for o in other} & set(names)
    pages = [get(limit=50, offset=o).json()["items"] for o in (0, 50, 100)]
    ids = [i["asset_id"] for page in pages for i in page]
    assert len(ids) == len(set(ids)) == 121                                          # every image once across pages

    seen, stop = _statements(db)
    try:
        get(limit=5)
        small = len(seen)
        seen.clear()
        get(limit=100)
        large = len(seen)
    finally:
        stop()
    assert small == large and large <= 8, (small, large)                            # not one query per image

    assert get(q="BULK-00").json()["total"] == 10                                     # name or reference, any case
    assert get(q="%").json()["total"] == 0 and get(q="_").json()["total"] == 0        # wildcards are literal
    assert get(q="x" * 201).status_code == 422
    scanned = get(scan_state="scanned").json()
    assert {i["name"] for i in scanned["items"]} == {"bulk image 007"}                # the fixture image has no digest yet
    assert get(scan_state="never_scanned").json()["total"] == 120
    assert get(criticality="high").json()["total"] == 40
    top = get(sort="open_findings", order="desc", limit=1).json()["items"][0]
    assert top["name"] == "bulk image 005"
    assert top["findings"] == {"open": 2, "critical": 1, "high": 1, "medium": 0, "low": 0, "informational": 0}
    assert get(sort="last_scanned", order="desc", limit=1).json()["items"][0]["name"] == "bulk image 007"
    crit = get(sort="criticality", order="desc", limit=40).json()["items"]
    assert {i["criticality"] for i in crit} == {"high"}
    assert get(sort="random").status_code == 422 and get(scan_state="maybe").status_code == 422

    fixture_item = next(i for i in get(q="app image").json()["items"])
    assert fixture_item["registry_status"] == "ok" and fixture_item["latest_result"]["import_status"] == "pending"
    assert fixture_item["findings"]["open"] == 0
    # Isolation: another organisation, and a project the user cannot see, are not found.
    b_admin = as_user(capi, tenant_b["users"][UserRole.ADMIN])
    assert b_admin.get("/api/v1/container/images", params={"project_id": str(project_a.id)}).status_code == 404


def test_an_invalid_image_sbom_is_recorded_as_a_failed_import(capi, db, analyst, image, registry, project_a):
    bad = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "nope"}).encode()
    row = record(db, image, output(D1, bad))
    c = as_user(capi, analyst)
    first = c.post(f"/api/v1/container/scan-results/{row.id}/import", params={"project_id": str(project_a.id), "analyse": "false"})
    assert first.status_code == 422 and first.json()["detail"] == "sbom_invalid"
    db.refresh(row)
    assert (row.import_status, row.import_error_code, row.sbom_content) == ("failed", "sbom_invalid", None)
    retry = c.post(f"/api/v1/container/scan-results/{row.id}/import", params={"project_id": str(project_a.id)})
    assert retry.status_code == 409


def test_import_hands_over_to_the_phase2_analysis(capi, db, analyst, image, registry, project_a, monkeypatch):
    from types import SimpleNamespace

    from app.modules.sbom_vulnerabilities import service as vservice
    calls = []
    monkeypatch.setattr(vservice, "request_analysis",
                        lambda db_, user, project: calls.append(project.id) or SimpleNamespace(id=uuid.UUID(int=7)))
    row = record(db, image, output())
    out = as_user(capi, analyst).post(f"/api/v1/container/scan-results/{row.id}/import",
                                      params={"project_id": str(project_a.id)}).json()
    assert calls == [project_a.id] and out["analysis"] == {"started": True, "analysis_id": str(uuid.UUID(int=7)), "code": None}

    def refuse(db_, user, project):
        raise vservice.AnalysisRefused("analysis_already_running")
    monkeypatch.setattr(vservice, "request_analysis", refuse)
    out = as_user(capi, analyst).post(f"/api/v1/container/scan-results/{row.id}/import",
                                      params={"project_id": str(project_a.id)}).json()
    assert out["analysis"] == {"started": False, "analysis_id": None, "code": "analysis_already_running"}


# ---------------------------------------------------------------- end to end: image SBOM -> distro matching -> image view

def _debian_advisory(db):
    rec = VulnSourceRecord(source="osv", source_id="DSA-5585-1", canonical_id="CVE-2023-5678", status="active",
                           modified_at=NOW, raw_sha256="0" * 64, summary="openssl: excessive time in DH key generation")
    db.add(rec)
    db.flush()
    db.add(VulnAlias(record_id=rec.id, alias="CVE-2023-5678", alias_type="cve"))
    db.add(VulnAffectedPackage(record_id=rec.id, ordinal=0, source="osv", ecosystem="Debian:12", package_name="openssl",
                               package_name_original="openssl",
                               ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}]}],
                               versions=[], versions_truncated=False))
    other = VulnSourceRecord(source="osv", source_id="DSA-9999-1", canonical_id="CVE-2099-0001", status="active",
                             modified_at=NOW, raw_sha256="1" * 64, summary="fixed before this image")
    db.add(other)
    db.flush()
    db.add(VulnAffectedPackage(record_id=other.id, ordinal=0, source="osv", ecosystem="Debian:12", package_name="bash",
                               package_name_original="bash",
                               ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.2.15-2"}]}],
                               versions=[], versions_truncated=False))
    db.commit()


def test_end_to_end_image_vulnerabilities(capi, db, analyst, image, registry, project_a, monkeypatch):
    from sqlalchemy.orm import Session

    from app.models.sbom_vulnerability import SbomVulnerabilityAnalysis as A
    from app.modules.container import service as cservice
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    from app.modules.sbom_vulnerabilities import service as vservice
    _debian_advisory(db)
    row = record(db, image, output(D1, sbom(LIBSSL, BASH, MUSL)))
    imported = as_user(capi, analyst).post(f"/api/v1/container/scan-results/{row.id}/import",
                                           params={"project_id": str(project_a.id), "analyse": "false"}).json()
    document_id = uuid.UUID(imported["document_id"])
    org = db.execute(text("SELECT organization_id FROM projects WHERE id = :p"), {"p": project_a.id}).scalar()
    analysis = A(organization_id=org, project_id=project_a.id, status="running", started_at=NOW)
    db.add(analysis)
    db.commit()
    # The real Phase 2 analysis loop on the test session (its REPEATABLE READ switch needs a fresh connection).
    monkeypatch.setattr(db, "connection", lambda **kw: Session.connection(db))
    summary = vservice._analyse(db, analysis.id, org, project_a.id)
    for key, value in summary.items():
        setattr(analysis, key, value)
    analysis.status, analysis.completed_at = "completed", datetime.now(UTC)
    db.commit()
    assert summary["confirmed_match_count"] == 1 and summary["component_count"] == 4         # 3 packages + the image
    results = {r.package_name: r for r in db.execute(text(
        "SELECT package_name, ecosystem, identification_status, confirmed_count, no_match_count FROM "
        "sbom_vulnerability_component_results WHERE analysis_id = :a"), {"a": analysis.id}).all()}
    assert (results["libssl3"].ecosystem, results["libssl3"].confirmed_count) == ("Debian:12", 1)
    assert (results["bash"].confirmed_count, results["bash"].no_match_count) == (0, 1)            # 5.2.15-2+b2 >= fixed
    assert results["musl"].ecosystem == "Alpine:v3.19"
    rows, total = prio.list_vulnerabilities(db, analysis, vex=False, document_id=document_id)
    assert total == 1 and rows[0]["canonical_id"] == "CVE-2023-5678"
    assert prio.list_vulnerabilities(db, analysis, vex=False, document_id=uuid.uuid4()) == ([], 0)
    export, meta = cservice.export_rows(db, _project(db, project_a.id), document_id)
    (line,) = export
    assert (line["vulnerability"], line["package"], line["version"], line["match_class"], line["fixed_versions"]) == (
        "CVE-2023-5678", "libssl3", "3.0.11-1~deb12u2", "confirmed", "3.0.13-1~deb12u1")
    csv_body = as_user(capi, analyst).get(f"/api/v1/container/images/{image.id}/vulnerabilities/export",
                                          params={"project_id": str(project_a.id), "format": "csv"})
    assert csv_body.status_code == 200 and "CVE-2023-5678" in csv_body.text and csv_body.text.startswith("vulnerability,")
    as_json = as_user(capi, analyst).get(f"/api/v1/container/images/{image.id}/vulnerabilities/export",
                                         params={"project_id": str(project_a.id), "format": "json"}).json()
    assert as_json["image"]["digest"] == D1 and as_json["rows"][0]["package"] == "libssl3"
    # The image security report (PDF) from the same records; viewers cannot generate it.
    from app.reports.renderer import renderer_available
    if renderer_available():
        import io

        from pypdf import PdfReader
        pdf = as_user(capi, analyst).get(f"/api/v1/container/images/{image.id}/report", params={"project_id": str(project_a.id)})
        assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF")
        text_ = " ".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.content)).pages)
        for needle in ("container image security report", "cve-2023-5678", "libssl3", "3.0.13-1~deb12u1", D1[:20]):
            assert needle in text_.lower(), needle
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE event_type = 'container.report_generated' "
                               "AND asset_id = :a"), {"a": image.id}).scalar() == 1


def _project(db, project_id):
    from app.models.project import Project
    return db.get(Project, project_id)


def test_csv_cells_cannot_become_formulas():
    from app.modules.container.service import to_csv
    import csv
    import io
    out = to_csv([{"vulnerability": "=HYPERLINK(\"http://x\")", "package": "+cmd", "summary": "@sum", "version": "-1"}])
    header, row = list(csv.reader(io.StringIO(out)))
    cells = dict(zip(header, row))
    assert (cells["vulnerability"], cells["package"], cells["summary"], cells["version"]) == (
        "'=HYPERLINK(\"http://x\")", "'+cmd", "'@sum", "'-1")


# ---------------------------------------------------------------- worker: revalidation, execution, recording

def _approved_image_job(db, image, admin, authorization):
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "container-image-sbom"))
    profile.is_enabled = True
    db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=image.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    return scan_job_service.create_scan_job(db, image.project_id, ScanJobCreate(asset_id=image.id, profile_id=profile.id), admin)


def _fake_registry(tmp_path):
    import httpx

    from app.scanners.container.syft_image import SyftImageAdapter
    from app.scanners.registry import AdapterRegistry
    from tests.test_container_registry_client import FakeRegistry, FakeSyft, _settings
    reg, syft = FakeRegistry(), FakeSyft(sbom=sbom(LIBSSL))
    registry = AdapterRegistry()
    registry.register(SyftImageAdapter(syft, transport=httpx.MockTransport(reg.handler), settings=_settings(tmp_path)))
    return registry, reg, syft


def test_the_worker_scans_an_approved_image_and_records_its_sbom_with_the_completion(db, flags, image, registry, admin,
                                                                                    authorization, tmp_path):
    from tests.test_worker import events, make_worker
    job = _approved_image_job(db, image, admin, authorization)
    adapters, reg, syft = _fake_registry(tmp_path)
    done = make_worker(db, registry=adapters).run_once(db)
    assert done.id == job.id and done.status is ScanStatus.COMPLETED, done.error_message
    row = db.scalar(select(ContainerImageScanResult).where(ContainerImageScanResult.scan_job_id == job.id))
    assert (row.resolved_digest, row.import_status, row.sbom_content) == (reg.top_digest, "pending", syft.sbom)
    types = [e.event_type for e in events(db, job.id)]
    assert types == ["scan_job.queued", "scan_job.claimed", "authorization.revalidated", "execution.started",
                     "container.image_scanned", "findings.ingested", "execution.completed"]
    completed = events(db, job.id, "execution.completed")[0].metadata_
    assert completed["image_resolved_digest"] == reg.top_digest and completed["image_tag_drift"] is False
    assert list(tmp_path.iterdir()) == []                                         # scratch removed


def test_the_worker_refuses_an_image_whose_registry_was_disabled_after_queueing(db, flags, image, registry, admin,
                                                                               authorization, tmp_path):
    from tests.test_worker import events, make_worker
    job = _approved_image_job(db, image, admin, authorization)
    registry.is_enabled = False
    db.commit()
    adapters, reg, syft = _fake_registry(tmp_path)
    done = make_worker(db, registry=adapters).run_once(db)
    assert done.status is ScanStatus.FAILED and done.outcome == "scope_rejected"
    assert reg.requests == [] and syft.calls == []                                 # nothing pulled, nothing executed
    assert events(db, job.id, "authorization.revalidation")[0].metadata_.get("reason") == "registry_not_allowed"
    assert db.scalar(select(ContainerImageScanResult).where(ContainerImageScanResult.scan_job_id == job.id)) is None


# ---------------------------------------------------------------- real Syft 1.57.2 output

FIXTURES = __import__("pathlib").Path(__file__).parent / "fixtures" / "container"


@pytest.mark.parametrize("fixture,ecosystem,fixed", [("syft-1.57.2-debian.cdx.json", "Debian:12", "3.0.13-1~deb12u1"),
                                                     ("syft-1.57.2-alpine.cdx.json", "Alpine:v3.19", "3.1.4-r6")])
def test_real_syft_output_imports_and_matches_distribution_advisories(capi, db, analyst, image, registry, project_a, monkeypatch,
                                                                       fixture, ecosystem, fixed):
    """SBOMs produced by the real pinned Syft (offline, synthetic Debian/Alpine images; docs: Phase 3 verification)."""
    from sqlalchemy.orm import Session

    from app.models.sbom_vulnerability import SbomVulnerabilityAnalysis as A
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    from app.modules.sbom_vulnerabilities import service as vservice
    content = (FIXTURES / fixture).read_bytes()
    assert json.loads(content)["specVersion"] == "1.6"
    rec = VulnSourceRecord(source="osv", source_id="TEST-OPENSSL-1", canonical_id="CVE-2023-5678", status="active",
                           modified_at=NOW, raw_sha256="2" * 64)
    db.add(rec)
    db.flush()
    db.add(VulnAffectedPackage(record_id=rec.id, ordinal=0, source="osv", ecosystem=ecosystem, package_name="openssl",
                               package_name_original="openssl",
                               ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
                               versions=[], versions_truncated=False))
    db.commit()
    row = record(db, image, output(D1, content))
    body = as_user(capi, analyst).post(f"/api/v1/container/scan-results/{row.id}/import",
                                       params={"project_id": str(project_a.id), "analyse": "false"})
    assert body.status_code == 200, body.text
    document_id = uuid.UUID(body.json()["document_id"])
    org = db.execute(text("SELECT organization_id FROM projects WHERE id = :p"), {"p": project_a.id}).scalar()
    analysis = A(organization_id=org, project_id=project_a.id, status="running", started_at=NOW)
    db.add(analysis)
    db.commit()
    monkeypatch.setattr(db, "connection", lambda **kw: Session.connection(db))
    summary = vservice._analyse(db, analysis.id, org, project_a.id)
    for key, value in summary.items():
        setattr(analysis, key, value)
    analysis.status, analysis.completed_at = "completed", datetime.now(UTC)
    db.commit()
    rows, total = prio.list_vulnerabilities(db, analysis, vex=False, document_id=document_id)
    assert total == 1 and rows[0]["canonical_id"] == "CVE-2023-5678" and rows[0]["best_rank"] == 0     # confirmed


# ---------------------------------------------------------------- opt-in: SBOMs of real images pulled in the live check

LIVE_DIR = os.environ.get("VAPT360_LIVE_SBOM_DIR")
LIVE_SBOMS = sorted(__import__("pathlib").Path(LIVE_DIR).glob("*_by_tag.cdx.json")) if LIVE_DIR else []


@pytest.mark.skipif(not LIVE_SBOMS, reason="opt-in: set VAPT360_LIVE_SBOM_DIR to the live check's /out directory")
@pytest.mark.parametrize("path", LIVE_SBOMS, ids=lambda p: p.name)
def test_live_pulled_image_sboms_import_identify_and_correlate(capi, db, analyst, image, registry, project_a, monkeypatch, path):
    """Real images pulled by digest through the egress proxy and scanned by Syft inside the hardened worker (live check).
    Every distribution package must get a release-qualified identity; an open advisory on one of the image's real
    source packages must be CONFIRMED and one fixed below the installed version NO_MATCH (real dpkg/apk/rpm ordering)."""
    from sqlalchemy.orm import Session

    from app.models.sbom_vulnerability import SbomVulnerabilityAnalysis as A
    from app.modules.container import service as cservice
    from app.modules.sbom.vulnerabilities.matching import ComponentInput, identify_component
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    from app.modules.sbom_vulnerabilities import service as vservice
    content = path.read_bytes()
    doc = json.loads(content)
    assert doc["specVersion"] == "1.6" and "/scratch" not in json.dumps(doc["metadata"])
    os_purls = [c["purl"] for c in doc["components"] if str(c.get("purl", "")).startswith(("pkg:deb/", "pkg:apk/", "pkg:rpm/"))]
    assert len(os_purls) >= 10
    idents = [identify_component(ComponentInput("a" * 64, purl=p, cpe=None, version=None)) for p in os_purls]
    unidentified = [p for p, i in zip(os_purls, idents) if i.package is None]
    assert unidentified == [], unidentified[:5]                       # every distro package gets an identity
    # One real package of the image, by its source name when it has one (what distribution advisories name).
    target = next(i for i in idents if i.package.alt_names) if any(i.package.alt_names for i in idents) else idents[0]
    pkg = target.package
    source = (pkg.alt_names or (pkg.name,))[0]
    for source_id, events, ordinal in (("LIVE-OPEN-1", [{"introduced": "0"}], 0),
                                       ("LIVE-FIXED-1", [{"introduced": "0"}, {"fixed": "0.0.1"}], 0)):
        rec = VulnSourceRecord(source="osv", source_id=source_id, canonical_id=f"CVE-2099-{9000 + len(source_id)}",
                               status="active", modified_at=NOW, raw_sha256=hashlib.sha256(source_id.encode()).hexdigest())
        db.add(rec)
        db.flush()
        db.add(VulnAffectedPackage(record_id=rec.id, ordinal=ordinal, source="osv", ecosystem=pkg.ecosystem, package_name=source,
                                   package_name_original=source, ranges=[{"type": "ECOSYSTEM", "events": events}], versions=[],
                                   versions_truncated=False))
    db.commit()
    row = record(db, image, output(D1, content))
    body = as_user(capi, analyst).post(f"/api/v1/container/scan-results/{row.id}/import",
                                       params={"project_id": str(project_a.id), "analyse": "false"})
    assert body.status_code == 200, body.text
    document_id = uuid.UUID(body.json()["document_id"])
    org = db.execute(text("SELECT organization_id FROM projects WHERE id = :p"), {"p": project_a.id}).scalar()
    analysis = A(organization_id=org, project_id=project_a.id, status="running", started_at=NOW)
    db.add(analysis)
    db.commit()
    monkeypatch.setattr(db, "connection", lambda **kw: Session.connection(db))
    summary = vservice._analyse(db, analysis.id, org, project_a.id)
    for key, value in summary.items():
        setattr(analysis, key, value)
    analysis.status, analysis.completed_at = "completed", datetime.now(UTC)
    db.commit()
    classes = dict(db.execute(text("SELECT source_id, match_class FROM sbom_component_vulnerability_matches WHERE analysis_id = :a"),
                              {"a": analysis.id}).all())
    assert classes.get("LIVE-OPEN-1") == "confirmed" and "LIVE-FIXED-1" not in classes      # fixed below installed: no match
    assert summary["no_match_count"] >= 1
    rows, total = prio.list_vulnerabilities(db, analysis, vex=False, document_id=document_id)
    assert total >= 1 and any(r["canonical_id"] == "CVE-2099-9011" for r in rows)
    export, _ = cservice.export_rows(db, _project(db, project_a.id), document_id)
    assert any(line["vulnerability"] == "CVE-2099-9011" and line["match_class"] == "confirmed" for line in export)
    print(f"\nLIVE {path.name}: {len(os_purls)} distro packages identified as {pkg.ecosystem}; advisory on '{source}' "
          f"({pkg.name} {target.version}) confirmed; fixed-below advisory no_match; components={summary['component_count']}")


def test_rw12_an_identical_active_container_job_is_refused_but_a_retry_after_cancel_is_allowed(db, flags, image, registry, admin, authorization):
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    from app.services.exceptions import ConflictError
    first = _approved_image_job(db, image, admin, authorization)
    assert first.status is ScanStatus.QUEUED
    data = ScanJobCreate(asset_id=image.id, profile_id=first.profile_id)
    before = len(db.scalars(select(ScanJob.id).where(ScanJob.asset_id == image.id)).all())
    with pytest.raises(ConflictError, match="already queued or running"):
        scan_job_service.create_scan_job(db, image.project_id, data, admin)
    assert len(db.scalars(select(ScanJob.id).where(ScanJob.asset_id == image.id)).all()) == before   # nothing written
    scan_job_service.cancel_scan_job(db, first.id, admin)
    retry = scan_job_service.create_scan_job(db, image.project_id, data, admin)
    assert retry.id != first.id and retry.status is ScanStatus.QUEUED
