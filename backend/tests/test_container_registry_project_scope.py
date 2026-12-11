"""P1-3 (2026-12-11): registry detail must not leak other projects' container data (BOLA).

DATABASE-BACKED: run only through the guarded runner against an approved disposable database (conftest migrates
TEST_DATABASE_URL to head). Never run unguarded.

A container registry is an organisation-level record, so any tenant member of its organisation may open it (another
organisation's id, or an unknown id, is 404). Every figure derived from images, scan results and scan jobs - image
count, successful scan count, last access, latest job, latest failure and its error message, project ids - covers only
the projects the caller may see (app.services.access_service.visible_project_ids): an Organisation Admin sees every
project of the organisation; analysts and viewers only projects where they hold a membership.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete

from app.models.asset import Asset
from app.models.container import ContainerRegistry
from app.models.enums import AssetType, ScanModule, ScanStatus, UserRole
from app.models.project_member import ProjectMember
from app.models.scan_job import ScanJob
from tests.test_container_scanning import D1, D2, as_user, capi, flags, output, record  # noqa: F401  (fixtures)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

A_ERROR = "A-VISIBLE-ERROR manifest unknown"
B_ERROR = "B-SECRET-ERROR pull access denied for org/b-secret"
B_TARGET = "ghcr.io/org/b-secret:1"


def _url(registry_id) -> str:
    return f"/api/v1/container/registries/{registry_id}"


def _image(db, project, target: str, name: str) -> Asset:
    asset = Asset(project_id=project.id, name=name, asset_type=AssetType.CONTAINER_IMAGE, target=target)
    db.add(asset)
    db.commit()
    return asset


def _job(db, asset, status: ScanStatus, error: str | None, created_at: datetime) -> ScanJob:
    job = ScanJob(project_id=asset.project_id, asset_id=asset.id, module=ScanModule.CONTAINER, scanner="syft-image",
                  status=status, outcome="execution_failed" if status is ScanStatus.FAILED else None,
                  error_message=error, created_at=created_at, finished_at=created_at)
    db.add(job)
    db.commit()
    return job


def _drop_membership(db, user, project) -> None:
    db.execute(delete(ProjectMember).where(ProjectMember.user_id == user.id, ProjectMember.project_id == project.id))
    db.commit()


@pytest.fixture
def scene(db, flags, admin, analyst, viewer, project_a, project_b):  # noqa: F811
    """One ghcr.io registry in the default organisation; one image in each of project A and project B, each with one
    successful scan result; a failed job in A and a NEWER failed job in B (so B would win if unfiltered)."""
    registry = ContainerRegistry(organization_id=admin.organization_id, name="GHCR", host="ghcr.io",
                                 auth_mode="anonymous", is_enabled=True)
    db.add(registry)
    db.commit()
    image_a = _image(db, project_a, "ghcr.io/org/a-app:1", "a app image")
    image_b = _image(db, project_b, B_TARGET, "b secret image")
    record(db, image_a, output(D1))
    record(db, image_b, output(D2))
    soon = datetime.now(UTC) + timedelta(hours=1)
    job_a = _job(db, image_a, ScanStatus.FAILED, A_ERROR, soon)
    job_b = _job(db, image_b, ScanStatus.FAILED, B_ERROR, soon + timedelta(hours=1))
    return {"registry": registry, "image_a": image_a, "image_b": image_b, "job_a": job_a, "job_b": job_b}


def _assert_no_project_b(resp, project_b) -> None:
    body = resp.text
    for needle in (B_ERROR, "B-SECRET-ERROR", "b-secret", str(project_b.id)):
        assert needle not in body, needle


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_a_member_of_project_a_only_sees_no_project_b_image_job_or_error(capi, db, scene, role, analyst, viewer,  # noqa: F811
                                                                         project_a, project_b):
    user = {"analyst": analyst, "viewer": viewer}[role]
    _drop_membership(db, user, project_b)
    resp = as_user(capi, user).get(_url(scene["registry"].id))
    assert resp.status_code == 200, resp.text
    d = resp.json()
    assert d["image_count"] == 1
    assert d["successful_scan_count"] == 1
    assert d["latest_job"]["id"] == str(scene["job_a"].id) and d["latest_job"]["project_id"] == str(project_a.id)
    assert d["latest_failure"]["id"] == str(scene["job_a"].id) and d["latest_failure"]["error_message"] == A_ERROR
    _assert_no_project_b(resp, project_b)


def test_a_member_of_project_b_only_sees_project_b_data(capi, db, scene, viewer, project_a, project_b):  # noqa: F811
    _drop_membership(db, viewer, project_a)
    d = as_user(capi, viewer).get(_url(scene["registry"].id)).json()
    assert d["image_count"] == 1 and d["successful_scan_count"] == 1
    assert d["latest_job"]["id"] == str(scene["job_b"].id) and d["latest_job"]["image_reference"] == B_TARGET
    assert d["latest_failure"]["error_message"] == B_ERROR and d["latest_failure"]["project_id"] == str(project_b.id)
    assert A_ERROR not in str(d) and "a-app" not in str(d)


def test_a_member_of_no_project_sees_the_registry_but_no_activity(capi, db, scene, analyst, project_a, project_b):  # noqa: F811
    _drop_membership(db, analyst, project_a)
    _drop_membership(db, analyst, project_b)
    resp = as_user(capi, analyst).get(_url(scene["registry"].id))
    assert resp.status_code == 200, resp.text
    d = resp.json()
    assert (d["host"], d["status"]) == ("ghcr.io", "ok")                       # the registry record itself
    assert (d["image_count"], d["successful_scan_count"], d["last_successful_access_at"]) == (0, 0, None)
    assert d["latest_job"] is None and d["latest_failure"] is None
    _assert_no_project_b(resp, project_b)
    assert A_ERROR not in resp.text and "a-app" not in resp.text


def test_the_organisation_admin_still_sees_every_project_of_the_organisation(capi, db, scene, admin, project_b):  # noqa: F811
    d = as_user(capi, admin).get(_url(scene["registry"].id)).json()
    assert d["image_count"] == 2 and d["successful_scan_count"] == 2
    assert d["latest_job"]["id"] == str(scene["job_b"].id)                     # the newest job of the organisation
    assert d["latest_failure"]["error_message"] == B_ERROR and d["latest_failure"]["project_id"] == str(project_b.id)


def test_another_organisation_gets_404_and_sees_only_its_own_data(capi, db, scene, admin, tenant_b):  # noqa: F811
    b_registry = ContainerRegistry(organization_id=tenant_b["org"].id, name="B GHCR", host="ghcr.io",
                                   auth_mode="anonymous", is_enabled=True)
    db.add(b_registry)
    db.commit()
    b_image = _image(db, tenant_b["project"], "ghcr.io/tenant-b/app:1", "tenant b image")
    record(db, b_image, output(D1))
    for role in (UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER):
        other = as_user(capi, tenant_b["users"][role])
        resp = other.get(_url(scene["registry"].id))
        assert resp.status_code == 404 and resp.json()["detail"] == "registry_not_found"
    own = as_user(capi, tenant_b["users"][UserRole.ADMIN]).get(_url(b_registry.id))
    assert own.status_code == 200 and own.json()["image_count"] == 1 and own.json()["successful_scan_count"] == 1
    assert "a-app" not in own.text and "b-secret" not in own.text and B_ERROR not in own.text
    # ...and organisation A cannot open organisation B's registry either.
    assert as_user(capi, admin).get(_url(b_registry.id)).status_code == 404


def test_a_guessed_registry_id_is_404(capi, db, scene, admin, analyst, viewer):  # noqa: F811
    for user in (admin, analyst, viewer):
        resp = as_user(capi, user).get(_url(uuid.uuid4()))
        assert resp.status_code == 404 and resp.json()["detail"] == "registry_not_found"
    assert as_user(capi, viewer).get(_url("not-a-uuid")).status_code == 422


def test_the_registry_list_carries_no_project_data(capi, db, scene, viewer, project_b):  # noqa: F811
    _drop_membership(db, viewer, project_b)
    resp = as_user(capi, viewer).get("/api/v1/container/registries")
    assert resp.status_code == 200 and [r["host"] for r in resp.json()] == ["ghcr.io"]
    _assert_no_project_b(resp, project_b)
