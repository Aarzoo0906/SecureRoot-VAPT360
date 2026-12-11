"""Phase 3 edge case: concurrent imports of the same container image (outstanding item, 2026-12-09).

Database-backed and COMMITTING. Opt-in (VAPT360_RUN_COMMITTED_RACE=1): it commits rows that cannot all be removed
(audit events are immutable), so run it only on a disposable database. It creates its OWN organisation, users, client,
project, registry and image assets and touches no shared row.

Two real HTTP requests to POST /api/v1/container/scan-results/{id}/import are released together (a barrier, two
TestClients, one committing database session per request, exactly like two API workers). Three scenarios, 10 rounds
each, every round on a fresh image asset:

A. the SAME scan result imported twice at once: both succeed with the same document; one SBOM document, one import
   audit event, the result imported once;
B. two scan results of the same image with IDENTICAL SBOM content (rescan, same digest): both succeed; one SBOM
   document (duplicate detection), both results imported and linked to it, one active SBOM for the image;
C. an OLDER and a NEWER result with different digests imported at once (CONT-1): whatever the order, the newer SBOM is
   the image's active one, the older is archived history, the image's current digest and last result are the newer.
"""
from __future__ import annotations

import os
import threading
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

RACE_ENV = "VAPT360_RUN_COMMITTED_RACE"
ROUNDS = 10

pytestmark = pytest.mark.skipif(
    os.environ.get(RACE_ENV) != "1",
    reason=f"opt-in ({RACE_ENV}=1): commits rows; run only on a disposable database")


@pytest.fixture
def container_flags(monkeypatch):
    from app.core import rate_limit
    from app.core.config import get_settings
    s = get_settings()
    for name, value in (("feature_sbom_enabled", True), ("feature_sbom_vulnerabilities_enabled", True),
                        ("feature_container_scanning_enabled", True), ("container_registry_allowlist", "ghcr.io,docker.io")):
        monkeypatch.setattr(s, name, value)
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)      # 60 imports in seconds; the limit is tested elsewhere
    rate_limit.limiter.reset()
    return s


@pytest.fixture
def world(test_engine, container_flags):
    from app.models.client import Client
    from app.models.container import ContainerRegistry
    from app.models.enums import UserRole
    from app.models.organization import Organization
    from app.models.project import Project
    from app.models.user import User

    tag = uuid.uuid4().hex[:10]
    s = Session(test_engine, expire_on_commit=False)
    org = Organization(name=f"import race org {tag}", slug=f"import-race-{tag}")
    s.add(org)
    s.flush()
    analyst = User(email=f"import-race-{tag}@example.com", full_name="Import Race Analyst", password_hash="x" * 60,
                   role=UserRole.ANALYST, organization_id=org.id)
    client_row = Client(name=f"import race client {tag}", organization_id=org.id)
    s.add_all([analyst, client_row])
    s.flush()
    project = Project(client_id=client_row.id, organization_id=org.id, name=f"import race project {tag}")
    s.add(project)
    s.flush()
    s.add(ContainerRegistry(organization_id=org.id, name="GHCR", host="ghcr.io", auth_mode="anonymous", is_enabled=True))
    s.commit()
    from app.models.project_member import ProjectMember
    s.add(ProjectMember(project_id=project.id, user_id=analyst.id, role="analyst", origin="manual"))
    s.commit()
    yield {"session": s, "tag": tag, "analyst": analyst, "project": project}
    s.close()


@pytest.fixture
def api(test_engine, world):
    from app.api.deps import get_current_user
    from app.db.session import get_db
    from app.modules.container.routes import router

    app = FastAPI()
    app.include_router(router, prefix="/api/v1")

    def _db():
        session = Session(test_engine, expire_on_commit=False)       # one committing session per request
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_current_user] = lambda: world["analyst"]
    with TestClient(app) as first, TestClient(app) as second:
        yield first, second


def _new_image(world, n):
    from app.models.asset import Asset
    from app.models.enums import AssetType
    s = world["session"]
    asset = Asset(project_id=world["project"].id, name=f"race image {world['tag']} {n}", asset_type=AssetType.CONTAINER_IMAGE,
                  target=f"ghcr.io/org/app-{world['tag']}-{n}:1.0")
    s.add(asset)
    s.commit()
    return asset


def _record(world, asset, digest, content):
    from app.models.container import ContainerImageScanResult
    from tests.test_container_scanning import adapter_result, make_job, output
    from app.services import container_result_service
    s = world["session"]
    out = output(digest, content).model_copy(update={"image_reference": asset.target,
                                                     "repository": asset.target.split("/", 1)[1].split(":")[0]})
    job = make_job(s, asset)
    meta = container_result_service.record(s, job, adapter_result(job, out), worker_id="worker-import-race")
    s.commit()
    return s.get(ContainerImageScanResult, uuid.UUID(meta["image_scan_result_id"]))


def _race(clients, world, result_ids):
    """Release the two import requests together; return [(status, json)] in thread order."""
    params = {"project_id": str(world["project"].id), "analyse": "false"}
    barrier, out = threading.Barrier(2), [None, None]

    def go(i):
        barrier.wait(timeout=30)
        r = clients[i].post(f"/api/v1/container/scan-results/{result_ids[i]}/import", params=params)
        out[i] = (r.status_code, r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=180)
    return out


def _state(test_engine, asset_id):
    from app.models.audit_event import AuditEvent
    from app.models.container import ContainerImage, ContainerImageScanResult
    from app.models.sbom import SbomDocument
    with Session(test_engine) as check:                               # an independent, fresh read
        docs = check.scalars(select(SbomDocument).where(SbomDocument.asset_id == asset_id)).all()
        results = check.scalars(select(ContainerImageScanResult).where(ContainerImageScanResult.asset_id == asset_id)
                                .order_by(ContainerImageScanResult.created_at)).all()
        images = check.scalars(select(ContainerImage).where(ContainerImage.asset_id == asset_id)).all()
        audits = check.scalar(select(func.count()).select_from(AuditEvent).where(
            AuditEvent.event_type == "container.sbom_imported", AuditEvent.asset_id == asset_id))
        return {"docs": [(d.id, d.archived_at is None, d.import_status) for d in docs],
                "results": [(r.id, r.import_status, r.sbom_document_id, r.resolved_digest, r.sbom_content is None)
                            for r in results],
                "images": [(i.digest, i.last_scan_result_id, i.sbom_document_id) for i in images], "audits": audits}


def test_the_same_result_imported_twice_at_once_imports_once(test_engine, world, api):
    from tests.test_container_scanning import BASH, D1, LIBSSL, sbom
    for n in range(ROUNDS):
        asset = _new_image(world, f"a{n}")
        row = _record(world, asset, D1, sbom(LIBSSL, BASH))
        out = _race(api, world, [row.id, row.id])
        assert [o[0] for o in out] == [200, 200], (n, out)
        assert out[0][1]["document_id"] == out[1][1]["document_id"], (n, out)
        st = _state(test_engine, asset.id)
        assert len(st["docs"]) == 1 and st["docs"][0][1:] == (True, "completed"), (n, st)
        assert st["results"] == [(row.id, "imported", st["docs"][0][0], D1, True)], (n, st)
        assert st["audits"] == 1, (n, st)
        assert st["images"] == [(D1, row.id, st["docs"][0][0])], (n, st)


def test_two_identical_rescans_imported_at_once_share_one_document(test_engine, world, api):
    from tests.test_container_scanning import BASH, D1, LIBSSL, sbom
    for n in range(ROUNDS):
        asset = _new_image(world, f"b{n}")
        content = sbom(LIBSSL, BASH)
        older = _record(world, asset, D1, content)
        newer = _record(world, asset, D1, content)
        out = _race(api, world, [older.id, newer.id] if n % 2 else [newer.id, older.id])
        assert [o[0] for o in out] == [200, 200], (n, out)
        st = _state(test_engine, asset.id)
        active = [d for d in st["docs"] if d[1]]
        assert len(st["docs"]) == 1 and len(active) == 1, (n, st)
        assert {r[1] for r in st["results"]} == {"imported"} and {r[2] for r in st["results"]} == {active[0][0]}, (n, st)
        assert st["images"] == [(D1, newer.id, active[0][0])], (n, st)             # the newer result is the last one
        assert st["audits"] == 2, (n, st)                                         # one per result


def test_older_and_newer_digests_imported_at_once_keep_the_newer_current(test_engine, world, api):
    from tests.test_container_scanning import BASH, D1, D2, LIBSSL, MUSL, sbom
    orders = set()
    for n in range(ROUNDS):
        asset = _new_image(world, f"c{n}")
        older = _record(world, asset, D1, sbom(LIBSSL, BASH))
        newer = _record(world, asset, D2, sbom(LIBSSL, BASH, MUSL))
        out = _race(api, world, [older.id, newer.id] if n % 2 else [newer.id, older.id])
        assert [o[0] for o in out] == [200, 200], (n, out)
        st = _state(test_engine, asset.id)
        docs = {d[0]: d[1] for d in st["docs"]}
        by_id = {r[0]: r for r in st["results"]}
        assert len(docs) == 2, (n, st)
        assert docs[by_id[newer.id][2]] is True and docs[by_id[older.id][2]] is False, (n, st)   # newer active, older archived
        current = [i for i in st["images"] if i[0] == D2]
        assert current and current[0][1] == newer.id and current[0][2] == by_id[newer.id][2], (n, st)
        assert {r[1] for r in st["results"]} == {"imported"}, (n, st)
        orders.add(tuple(sorted(o[1]["result"]["id"] for o in out)))
    assert len(orders) == ROUNDS
