"""P1-3 (2026-12-11): registry detail project scoping, database-free (run with --noconftest).

The DB-backed API proof is tests/test_container_registry_project_scope.py (guarded runner only). These cover the pure
filtering helpers and that registry_detail never reads images, results or jobs for a caller with no visible project.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app.modules.container import service

P_A, P_B = uuid.UUID(int=0xA), uuid.UUID(int=0xB)
IMG_A, IMG_B, IMG_A_QUAY = uuid.UUID(int=1), uuid.UUID(int=2), uuid.UUID(int=3)
T0 = datetime(2026, 12, 11, 10, 0, tzinfo=UTC)


def _asset(id_, project, target):
    return SimpleNamespace(id=id_, project_id=project, target=target)


def _job(project, asset, status, minutes, error=None):
    return SimpleNamespace(id=uuid.uuid4(), project_id=project, asset_id=asset, status=SimpleNamespace(value=status),
                           outcome=None, error_message=error, created_at=T0 + timedelta(minutes=minutes),
                           finished_at=None)


ASSETS = [_asset(IMG_A, P_A, "ghcr.io/org/a-app:1"), _asset(IMG_B, P_B, "ghcr.io/org/b-secret:1"),
          _asset(IMG_A_QUAY, P_A, "quay.io/org/other:1"), _asset(uuid.UUID(int=4), P_A, "not a reference")]


def test_registry_images_keeps_only_visible_projects_and_the_registry_host():
    assert service.registry_images(ASSETS, "ghcr.io", {P_A}) == {IMG_A: "ghcr.io/org/a-app:1"}
    assert service.registry_images(ASSETS, "ghcr.io", {P_B}) == {IMG_B: "ghcr.io/org/b-secret:1"}
    assert service.registry_images(ASSETS, "ghcr.io", {P_A, P_B}) == {IMG_A: "ghcr.io/org/a-app:1",
                                                                      IMG_B: "ghcr.io/org/b-secret:1"}
    assert service.registry_images(ASSETS, "ghcr.io", set()) == {}
    assert service.registry_images(ASSETS, "quay.io", {P_A}) == {IMG_A_QUAY: "quay.io/org/other:1"}


def _jobs():
    # Newest first, as the query orders them; project B's failure is the newest of all.
    return [_job(P_B, IMG_B, "failed", 30, "B-SECRET-ERROR"), _job(P_A, IMG_A, "completed", 20),
            _job(P_A, IMG_A, "failed", 10, "A-ERROR"), _job(P_B, IMG_B, "completed", 5)]


def test_registry_activity_ignores_jobs_of_invisible_projects():
    jobs = _jobs()
    images = service.registry_images(ASSETS, "ghcr.io", {P_A})
    latest, failure = service.registry_activity(jobs, images, frozenset({P_A}))
    assert latest.id == jobs[1].id and latest.project_id == P_A and latest.status == "completed"
    assert failure.id == jobs[2].id and failure.error_message == "A-ERROR"


def test_registry_activity_drops_a_foreign_job_even_if_its_image_id_were_known():
    """Defence in depth: a job of an invisible project is skipped although its asset id is in the image map."""
    jobs = _jobs()
    images = {IMG_A: "ghcr.io/org/a-app:1", IMG_B: "ghcr.io/org/b-secret:1"}
    latest, failure = service.registry_activity(jobs, images, frozenset({P_A}))
    assert {latest.project_id, failure.project_id} == {P_A}
    assert "B-SECRET-ERROR" not in repr((latest, failure))


def test_registry_activity_for_an_admin_view_of_every_project():
    jobs = _jobs()
    images = service.registry_images(ASSETS, "ghcr.io", {P_A, P_B})
    latest, failure = service.registry_activity(jobs, images, frozenset({P_A, P_B}))
    assert latest.id == failure.id == jobs[0].id and failure.error_message == "B-SECRET-ERROR"


def test_registry_activity_without_visible_projects_is_empty():
    assert service.registry_activity(_jobs(), {}, frozenset()) == (None, None)


class _NoQueries:
    """A session that fails the test if registry_detail reads images, scan results or jobs."""

    def execute(self, *a, **k):  # pragma: no cover - reaching this is the failure
        raise AssertionError("registry_detail queried project data for a caller with no visible project")


def _registry_row(org):
    now = datetime.now(UTC)
    return SimpleNamespace(id=uuid.uuid4(), organization_id=org, name="GHCR", host="ghcr.io", auth_mode="anonymous",
                           credential_ref=None, is_enabled=True, created_at=now, updated_at=now)


def test_registry_detail_reads_no_project_data_when_no_project_is_visible(monkeypatch):
    org = uuid.uuid4()
    row = _registry_row(org)
    monkeypatch.setattr(service, "_get_registry", lambda db, o, rid: row if o == org else None)
    monkeypatch.setattr(service, "operator_allowlist", lambda: frozenset({"ghcr.io"}))
    monkeypatch.setattr(service, "visible_project_ids", lambda db, user: set())
    user = SimpleNamespace(id=uuid.uuid4(), organization_id=org)
    d = service.registry_detail(_NoQueries(), user, row.id)
    assert (d.host, d.status, d.image_count, d.successful_scan_count) == ("ghcr.io", "ok", 0, 0)
    assert d.latest_job is None and d.latest_failure is None and d.last_successful_access_at is None


def test_registry_detail_without_an_organisation_is_not_found():
    with pytest.raises(service.ContainerError) as err:
        service.registry_detail(_NoQueries(), SimpleNamespace(id=uuid.uuid4(), organization_id=None), uuid.uuid4())
    assert (err.value.status, err.value.code) == (404, "registry_not_found")


def test_registry_detail_scopes_by_the_callers_visible_projects(monkeypatch):
    """The visible-project helper is called with the caller (not just the organisation)."""
    org = uuid.uuid4()
    row = _registry_row(org)
    seen = []
    monkeypatch.setattr(service, "_get_registry", lambda db, o, rid: row)
    monkeypatch.setattr(service, "operator_allowlist", lambda: frozenset())
    monkeypatch.setattr(service, "visible_project_ids", lambda db, user: seen.append(user) or set())
    user = SimpleNamespace(id=uuid.uuid4(), organization_id=org)
    d = service.registry_detail(_NoQueries(), user, row.id)
    assert seen == [user] and d.status == "not_allowed_by_operator"
