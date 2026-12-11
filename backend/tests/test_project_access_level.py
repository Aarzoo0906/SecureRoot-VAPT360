"""D-03 (2026-12-07): GET /projects/{id} reports the caller's effective access (`my_access`) so the UI can hide write
actions the API would refuse. The value comes from access_service.effective_level, the rule every route enforces; the
API stays authoritative and still refuses the write (checked here through a real Phase 2 write route).

Runs against an approved, identity-verified DISPOSABLE test database (tests/db_guard.py); every test is rolled back.
"""
from __future__ import annotations

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from app.api.routes import auth as auth_routes
from app.api.routes import projects as project_routes
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.project_member import ProjectMember
from app.modules import mount_enabled_modules
from app.services import auth_service
from tests.conftest import STRONG_PASSWORD, _login
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)


@pytest.fixture
def api(db):
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    router.include_router(auth_routes.router)
    router.include_router(project_routes.router)
    mount_enabled_modules(router, get_settings().model_copy(update={
        "feature_sbom_enabled": True, "feature_sbom_vulnerabilities_enabled": True}))
    app.include_router(router)

    def _db():
        yield db

    app.dependency_overrides[get_db] = _db
    with TestClient(app) as c:
        yield c


def _user(db, email, role, memberships):
    user = auth_service.register_user(db, organization_id=auth_service.default_organization_id(db), email=email,
                                      full_name=email.split("@")[0], password=STRONG_PASSWORD, role=role)
    for project, member_role in memberships:
        db.add(ProjectMember(project_id=project.id, user_id=user.id, role=member_role, origin="manual"))
    db.commit()
    return user


def _access(api, headers, project):
    r = api.get(f"/api/v1/projects/{project.id}", headers=headers)
    return r.json()["my_access"] if r.status_code == 200 else r.status_code


def test_my_access_is_the_effective_project_level_for_every_role(db, api, project_a, project_b, admin, analyst, viewer):
    mixed = _user(db, "mixed.analyst@example.com", UserRole.ANALYST, [(project_a, "viewer"), (project_b, "analyst")])
    capped = _user(db, "capped.viewer@example.com", UserRole.VIEWER, [(project_a, "analyst")])
    outsider = _user(db, "outsider.analyst@example.com", UserRole.ANALYST, [(project_b, "analyst")])
    h = {name: _login(api, u.email) for name, u in (("admin", admin), ("analyst", analyst), ("viewer", viewer),
                                                     ("mixed", mixed), ("capped", capped), ("outsider", outsider))}
    expected = {"admin": ("write", "write"), "analyst": ("write", "write"), "viewer": ("read", "read"),
                "mixed": ("read", "write"),          # global analyst, project viewer on A: the project role wins
                "capped": ("read", 404),             # a membership never elevates a global viewer; no membership on B
                "outsider": (404, "write")}          # no membership: invisible, not merely read-only
    got = {name: (_access(api, h[name], project_a), _access(api, h[name], project_b)) for name in expected}
    assert got == expected


def test_the_api_still_refuses_a_write_the_ui_hides(db, api, project_a, project_b):
    mixed = _user(db, "mixed2.analyst@example.com", UserRole.ANALYST, [(project_a, "viewer"), (project_b, "analyst")])
    headers = _login(api, mixed.email)
    assert _access(api, headers, project_a) == "read"
    refused = api.post("/api/v1/sbom/vulnerability-analyses", params={"project_id": str(project_a.id)}, headers=headers)
    assert refused.status_code == 403                                      # authoritative: project write is required
    allowed = api.post("/api/v1/sbom/vulnerability-analyses", params={"project_id": str(project_b.id)}, headers=headers)
    assert allowed.status_code not in (403, 404), allowed.text             # write access on B passes the guard


def test_other_tenants_never_see_the_project_or_its_access(db, api, project_a, tenant_b):
    b_admin = tenant_b["users"][UserRole.ADMIN]
    headers = _login(api, b_admin.email)
    assert _access(api, headers, project_a) == 404                       # another organisation: not found
    assert _access(api, headers, tenant_b["project"]) == "write"          # their own project: admin, write
