"""RW-12 C/D: two simultaneous requests for the same container scan create exactly one queued job.

Database-backed and COMMITTING. Opt-in (VAPT360_RUN_COMMITTED_RACE=1): it commits rows that cannot all be removed
(audit events are immutable), so run it only on a disposable database. Isolation from every other test: it creates
its OWN organisation, users, client, project, registry and image; the only shared row it touches is the seeded
`container-image-sbom` profile's `is_enabled`, which is restored in `finally`.

What it proves (pure tests cannot): `create_scan_job` takes the project row lock (`lock_project`, SELECT ... FOR
UPDATE) before `assert_no_active_duplicate`, so two independent transactions released together are serialised: one
gets the job, the other a ConflictError, and exactly one QUEUED row exists. Repeated 20 times.
"""
from __future__ import annotations

import os
import threading
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

RACE_ENV = "VAPT360_RUN_COMMITTED_RACE"
ROUNDS = 20

pytestmark = pytest.mark.skipif(
    os.environ.get(RACE_ENV) != "1",
    reason=f"opt-in ({RACE_ENV}=1): commits rows; run only on a disposable database")


@pytest.fixture
def container_flags(monkeypatch):
    from app.core.config import get_settings
    s = get_settings()
    for name, value in (("feature_sbom_enabled", True), ("feature_sbom_vulnerabilities_enabled", True),
                        ("feature_container_scanning_enabled", True), ("container_registry_allowlist", "ghcr.io,docker.io")):
        monkeypatch.setattr(s, name, value)
    return s


def _seed(engine, tag):
    from app.models.asset import Asset
    from app.models.client import Client
    from app.models.container import ContainerRegistry
    from app.models.enums import AssetType, ScopeDecision, UserRole
    from app.models.organization import Organization
    from app.models.project import Project
    from app.models.scan_profile import ScanProfile
    from app.models.user import User
    from app.schemas.authorization import AuthorizationCreate
    from app.schemas.scope import ScopeEntryCreate
    from app.services import authorization_service, scope_service
    from tests.conftest import authorization_body

    s = Session(engine, expire_on_commit=False)
    org = Organization(name=f"race org {tag}", slug=f"race-{tag}")
    s.add(org)
    s.flush()
    admin = User(email=f"race-admin-{tag}@example.com", full_name="Race Admin", password_hash="x" * 60,
                 role=UserRole.ADMIN, organization_id=org.id)
    client_row = Client(name=f"race client {tag}", organization_id=org.id)
    s.add_all([admin, client_row])
    s.flush()
    project = Project(client_id=client_row.id, organization_id=org.id, name=f"race project {tag}")
    s.add(project)
    s.flush()
    image = Asset(project_id=project.id, name=f"race image {tag}", asset_type=AssetType.CONTAINER_IMAGE,
                  target=f"ghcr.io/race-{tag}/app:1.0")
    s.add_all([image, ContainerRegistry(organization_id=org.id, name="GHCR", host="ghcr.io", auth_mode="anonymous",
                                        is_enabled=True)])
    s.commit()
    profile = s.scalar(select(ScanProfile).where(ScanProfile.key == "container-image-sbom"))
    authorization = authorization_service.create_authorization(s, project.id, AuthorizationCreate(**authorization_body()), admin)
    scope_service.add_scope_entry(s, authorization.id, ScopeEntryCreate(asset_id=image.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(s, authorization.id, admin)
    return s, admin, project, image, profile


def test_two_simultaneous_identical_container_jobs_create_exactly_one(test_engine, container_flags):
    from app.models.enums import ScanStatus
    from app.models.scan_job import ScanJob
    from app.models.scan_profile import ScanProfile
    from app.models.user import User
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    from app.services.exceptions import ConflictError

    tag = uuid.uuid4().hex[:10]
    seed, admin, project, image, profile = _seed(test_engine, tag)
    was_enabled = profile.is_enabled
    profile.is_enabled = True
    seed.commit()
    outcomes = []
    try:
        for round_no in range(ROUNDS):
            results, barrier = [], threading.Barrier(2)

            def worker():
                s = Session(test_engine, expire_on_commit=False)
                try:
                    barrier.wait(timeout=30)
                    job = scan_job_service.create_scan_job(s, project.id, ScanJobCreate(asset_id=image.id, profile_id=profile.id),
                                                           s.get(User, admin.id))
                    results.append(("created", job.id))
                except ConflictError as exc:
                    s.rollback()
                    results.append(("conflict", str(exc)))
                except Exception as exc:                              # noqa: BLE001 - reported by the assertion
                    s.rollback()
                    results.append(("error", f"{type(exc).__name__}: {exc}"))
                finally:
                    s.close()

            threads = [threading.Thread(target=worker) for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=120)
            kinds = sorted(k for k, _ in results)
            with Session(test_engine) as check:                     # an independent, fresh read
                queued = check.scalar(select(func.count()).select_from(ScanJob).where(
                    ScanJob.asset_id == image.id, ScanJob.status == ScanStatus.QUEUED))
            outcomes.append((round_no, kinds, queued))
            assert kinds == ["conflict", "created"], (round_no, results)
            assert queued == 1, (round_no, queued)
            created = next(v for k, v in results if k == "created")
            seed.expire_all()
            scan_job_service.cancel_scan_job(seed, created, seed.get(User, admin.id))   # a retry is allowed afterwards
        total = seed.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.asset_id == image.id))
        assert total == ROUNDS
        assert seed.scalar(select(func.count()).select_from(ScanJob).where(
            ScanJob.asset_id == image.id, ScanJob.status.in_((ScanStatus.QUEUED, ScanStatus.RUNNING)))) == 0
    finally:
        seed.rollback()
        p = seed.get(ScanProfile, profile.id)
        p.is_enabled = was_enabled
        seed.commit()
        seed.close()
        print(f"\nRACE container jobs: {len(outcomes)} rounds, outcomes={sorted(set((tuple(k), q) for _, k, q in outcomes))}")
