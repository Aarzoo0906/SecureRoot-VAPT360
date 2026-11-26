"""Task 4 (2026-11-25): Viewer read-only access to ASSIGNED projects.

A viewer member reads every project-level resource of the projects they are
assigned to, cannot write anything, never sees unassigned projects of their
own organisation (404) or anything of another organisation (404), and a
project membership never raises their account role.
"""
import uuid

import pytest
from sqlalchemy import select

from app.models.enums import UserRole
from app.models.finding import Finding
from app.models.project_member import ProjectMember
from app.models.scan_job import ScanJob
from app.services import auth_service
from tests.conftest import STRONG_PASSWORD, _login
from tests.test_findings_api import seeded  # noqa: F401  (fixture)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1"


@pytest.fixture
def vera(db, project_a):
    """A viewer account that is a member of project A ONLY."""
    user = auth_service.register_user(db, email="vera.viewer@example.com", full_name="Vera Viewer",
                                      password=STRONG_PASSWORD, role=UserRole.VIEWER,
                                      organization_id=project_a.organization_id)
    db.add(ProjectMember(project_id=project_a.id, user_id=user.id, role="viewer", origin="manual"))
    db.commit()
    return user


@pytest.fixture
def vh(client, vera):
    return _login(client, vera.email)


def _ids(db, project, model, col="project_id"):
    return list(db.scalars(select(model.id).where(getattr(model, col) == project.id)))


# --------------------------------------------------------------------- positive
def test_viewer_reads_every_project_level_resource_of_an_assigned_project(
        client, db, seeded, authorization, project_a, asset_a, vh):  # noqa: F811
    from app.models.asset import Asset
    from app.models.enums import AssetType
    api_asset = Asset(project_id=project_a.id, name="Viewer API", asset_type=AssetType.API, target="https://api.example.com/")
    mobile_asset = Asset(project_id=project_a.id, name="Viewer app", asset_type=AssetType.MOBILE_APPLICATION,
                         target="com.example.viewer", attributes={"platform": "android"})
    db.add_all([api_asset, mobile_asset])
    db.commit()
    finding_id = _ids(db, project_a, Finding)[0]
    job_id = _ids(db, project_a, ScanJob)[0]
    profiles = client.get(f"{API}/scan-profiles", headers=vh)
    assert profiles.status_code == 200 and profiles.json()
    reads = [
        f"/projects/{project_a.id}", f"/projects/{project_a.id}/assets", f"/assets/{asset_a.id}",
        f"/assets/{asset_a.id}/authorization-status",
        f"/projects/{project_a.id}/authorizations", f"/authorizations/{authorization.id}",
        f"/authorizations/{authorization.id}/scope", f"/authorizations/{authorization.id}/approvals",
        f"/scan-profiles/{profiles.json()[0]['id']}",
        f"/projects/{project_a.id}/scan-jobs", f"/scan-jobs/{job_id}",
        f"/findings?project_id={project_a.id}", f"/findings/{finding_id}", f"/findings/{finding_id}/history",
        f"/findings/{finding_id}/occurrences", f"/findings/{finding_id}/comments", "/findings/summary",
        f"/projects/{project_a.id}/reports", f"/assets/{api_asset.id}/specifications",
        f"/assets/{mobile_asset.id}/mobile-artifacts", f"/dashboard/summary?project_id={project_a.id}",
        "/search?q=Lab", "/notifications", "/organization", "/auth/me",
    ]
    for path in reads:
        r = client.get(API + path, headers=vh)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])


def test_viewer_lists_only_assigned_projects_and_their_clients(client, project_a, project_b, vh):
    projects = [p["id"] for p in client.get(f"{API}/projects", headers=vh).json()]
    assert projects == [str(project_a.id)]
    clients = [c["id"] for c in client.get(f"{API}/clients", headers=vh).json()]
    assert clients == [str(project_a.client_id)]                            # never organisation-wide
    findings = client.get(f"{API}/findings", params={"limit": 200}, headers=vh).json()["items"]
    assert all(f["project_id"] == str(project_a.id) for f in findings)


# --------------------------------------------------------------------- negative
@pytest.fixture
def write_calls(db, seeded, authorization, project_a, asset_a):  # noqa: F811
    finding_id = _ids(db, project_a, Finding)[0]
    job_id = _ids(db, project_a, ScanJob)[0]
    p, a, z, f, j = project_a.id, asset_a.id, authorization.id, finding_id, job_id
    return [
        ("PATCH", f"/projects/{p}", {"name": "x"}), ("DELETE", f"/projects/{p}", None),
        ("POST", f"/clients/{project_a.client_id}/projects", {"name": "x"}), ("POST", "/clients", {"name": "x"}),
        ("POST", f"/projects/{p}/assets", {"name": "x", "asset_type": "domain", "target": "x.example.com"}),
        ("PATCH", f"/assets/{a}", {"name": "x"}), ("DELETE", f"/assets/{a}", None),
        ("POST", f"/projects/{p}/authorizations", {}), ("PATCH", f"/authorizations/{z}", {"authorized_party": "x"}),
        ("POST", f"/authorizations/{z}/revoke", {"reason": "x"}),
        ("POST", f"/authorizations/{z}/scope", {"asset_id": str(a), "decision": "included"}),
        ("POST", f"/authorizations/{z}/approve", None),
        ("POST", f"/projects/{p}/scan-jobs", {}), ("POST", f"/scan-jobs/{j}/cancel", {}), ("POST", f"/scan-jobs/{j}/rerun", {}),
        ("POST", f"/assets/{a}/mobile-artifacts", None), ("POST", f"/assets/{a}/specifications", {}),
        ("POST", f"/assets/{a}/specifications/validate", {}),
        ("POST", f"/projects/{p}/assets/{a}/imports/greenbone", None),
        ("PATCH", f"/findings/{f}/status", {"status": "confirmed"}),
        ("PATCH", f"/findings/{f}/status", {"status": "accepted_risk", "reason": "x"}),          # risk acceptance
        ("POST", "/findings/bulk-status", {"finding_ids": [str(f)], "status": "confirmed"}),
        ("POST", f"/findings/{f}/comments", {"body": "x"}),
        ("POST", f"/projects/{p}/reports/preview", {}), ("POST", f"/projects/{p}/reports/pdf", {}),
        ("GET", f"/projects/{p}/members", None), ("POST", f"/projects/{p}/members", {}),
        ("GET", "/users", None), ("GET", "/audit-events", None), ("PATCH", "/organization", {"name": "x"}),
        ("GET", "/organization/users", None), ("GET", "/organization/invitations", None),
        ("POST", "/organization/invitations", {"email": "a@example.com", "role": "viewer"}),
        ("GET", "/organization/reports", None),
        ("GET", "/platform/overview", None), ("GET", "/platform/users", None), ("GET", "/platform/invitations", None),
    ]


def test_viewer_cannot_write_anything_or_reach_administration(client, db, vh, write_calls, project_a):
    before = db.get(type(project_a), project_a.id).name
    for method, path, body in write_calls:
        r = client.request(method, API + path, json=body, headers=vh)
        assert r.status_code == 403, (method, path, r.status_code, r.text[:200])
    db.expire_all()
    assert db.get(type(project_a), project_a.id).name == before


# --------------------------------------------------------------------- isolation
def test_viewer_cannot_open_an_unassigned_project_of_the_same_organisation(client, db, seeded, project_b, asset_b, vh):  # noqa: F811
    fb = _ids(db, project_b, Finding)[0]
    jb = _ids(db, project_b, ScanJob)[0]
    for path in (f"/projects/{project_b.id}", f"/projects/{project_b.id}/assets", f"/assets/{asset_b.id}",
                 f"/projects/{project_b.id}/scan-jobs", f"/scan-jobs/{jb}", f"/findings/{fb}",
                 f"/findings/{fb}/history", f"/projects/{project_b.id}/reports", f"/findings?project_id={project_b.id}"):
        assert client.get(API + path, headers=vh).status_code == 404, path


def test_viewer_cannot_reach_another_organisation(client, tenant_b, vh):  # noqa: F811
    b = tenant_b
    for path in (f"/projects/{b['project'].id}", f"/assets/{b['asset'].id}", f"/findings/{b['finding'].id}",
                 f"/scan-jobs/{b['job'].id}", f"/authorizations/{b['authorization'].id}",
                 f"/findings/{b['finding'].id}/comments", f"/clients/{b['client'].id}"):
        assert client.get(API + path, headers=vh).status_code == 404, path


def test_manipulated_ids_never_bypass_membership(client, vh):
    for path in (f"/projects/{uuid.uuid4()}", f"/assets/{uuid.uuid4()}", f"/scan-jobs/{uuid.uuid4()}",
                 f"/findings/{uuid.uuid4()}", f"/authorizations/{uuid.uuid4()}"):
        assert client.get(API + path, headers=vh).status_code == 404, path


def test_membership_never_elevates_the_account_role(client, db, seeded, project_a, vera, vh):  # noqa: F811
    """Even an 'analyst' project membership leaves a viewer account read-only."""
    m = db.scalar(select(ProjectMember).where(ProjectMember.user_id == vera.id))
    m.role = "analyst"
    db.commit()
    f = _ids(db, project_a, Finding)[0]
    assert client.get(f"{API}/findings/{f}", headers=vh).status_code == 200
    assert client.patch(f"{API}/findings/{f}/status", json={"status": "confirmed"}, headers=vh).status_code == 403
    assert client.post(f"{API}/findings/{f}/comments", json={"body": "x"}, headers=vh).status_code == 403
    assert client.post(f"{API}/projects/{project_a.id}/scan-jobs", json={}, headers=vh).status_code == 403
    assert client.get(f"{API}/auth/me", headers=vh).json()["role"] == "viewer"


def test_super_admin_still_has_no_project_data_access(client, project_a, super_admin_headers):
    assert client.get(f"{API}/projects/{project_a.id}", headers=super_admin_headers).status_code == 403
    assert client.get(f"{API}/scan-profiles", headers=super_admin_headers).status_code == 403
