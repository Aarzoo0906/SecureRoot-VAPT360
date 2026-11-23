"""Multi-tenancy (2026-11-23): organisation isolation, four roles, platform admin.

Organisation A is the seeded default organisation (fixtures admin / analyst /
viewer, project_a, project_b). Organisation B is built here with its own
admin, analyst, viewer, client, project, asset, authorization, scan job,
finding and comment. Every object route is called by every org-A role with
org-B identifiers: the answer is never a success and never contains B's data.
"""
import uuid

import pytest
from sqlalchemy import select

from app.models.client import Client
from app.models.enums import FindingStatus, UserRole
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.organization import Organization, OrganizationStatus
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.asset import Asset
from app.models.enums import AssetType, Severity
from app.schemas.authorization import AuthorizationCreate
from app.services import auth_service, authorization_service, finding_service
from tests.conftest import STRONG_PASSWORD, _login, authorization_body
from tests.test_finding_ingestion import finding as make_finding, make_job, result

API = "/api/v1"
MARK = "TENANT-B-SECRET-MARKER"


@pytest.fixture
def tenant_b(db):
    org = Organization(name="Org B Ltd", slug="org-b")
    db.add(org)
    db.flush()
    users = {
        role: auth_service.register_user(db, email=f"{role.value}.b@example.org", full_name=f"B {role.value}",
                                         password=STRONG_PASSWORD, role=role, organization_id=org.id)
        for role in (UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)
    }
    client_row = Client(name=f"{MARK} client", created_by_id=users[UserRole.ADMIN].id)
    db.add(client_row)
    db.flush()
    project = Project(client_id=client_row.id, name=f"{MARK} project", code="SHARED-CODE-1",
                      created_by_id=users[UserRole.ADMIN].id)
    db.add(project)
    db.flush()
    for role in (UserRole.ANALYST, UserRole.VIEWER):
        db.add(ProjectMember(project_id=project.id, user_id=users[role].id, role=role.value, origin="manual"))
    asset = Asset(project_id=project.id, name=f"{MARK} asset", asset_type=AssetType.DOMAIN, target="victim.example.org")
    db.add(asset)
    db.commit()
    authz = authorization_service.create_authorization(db, project.id, AuthorizationCreate(**authorization_body(reference="B-AUTH-1")),
                                                       users[UserRole.ADMIN])
    job = make_job(db, asset)
    finding_service.ingest_result(db, job, result(job, [
        make_finding(asset, rule="b-rule", title=f"{MARK} finding", severity=Severity.CRITICAL, location="https://victim.example.org/"),
    ]))
    db.commit()
    f = db.scalar(select(Finding).where(Finding.asset_id == asset.id))
    comment = FindingComment(finding_id=f.id, author_id=users[UserRole.ANALYST].id, body=f"{MARK} comment")
    db.add(comment)
    db.commit()
    return {"org": org, "users": users, "client": client_row, "project": project, "asset": asset,
            "authorization": authz, "job": job, "finding": f, "comment": comment}


def _routes(b):
    p, a, z, j, f, u = b["project"], b["asset"], b["authorization"], b["job"], b["finding"], b["users"][UserRole.ANALYST]
    return [
        ("GET", f"{API}/clients/{b['client'].id}", None),
        ("PATCH", f"{API}/clients/{b['client'].id}", {"name": "pwned"}),
        ("DELETE", f"{API}/clients/{b['client'].id}", None),
        ("GET", f"{API}/clients/{b['client'].id}/projects", None),
        ("POST", f"{API}/clients/{b['client'].id}/projects", {"name": "x"}),
        ("GET", f"{API}/projects/{p.id}", None),
        ("PATCH", f"{API}/projects/{p.id}", {"name": "pwned"}),
        ("DELETE", f"{API}/projects/{p.id}", None),
        ("GET", f"{API}/projects/{p.id}/members", None),
        ("POST", f"{API}/projects/{p.id}/members", {"user_id": str(u.id), "role": "viewer"}),
        ("DELETE", f"{API}/projects/{p.id}/members/{u.id}", None),
        ("GET", f"{API}/projects/{p.id}/assets", None),
        ("POST", f"{API}/projects/{p.id}/assets", {"name": "x", "asset_type": "domain", "target": "x.example.com"}),
        ("GET", f"{API}/assets/{a.id}", None),
        ("PATCH", f"{API}/assets/{a.id}", {"name": "pwned"}),
        ("DELETE", f"{API}/assets/{a.id}", None),
        ("GET", f"{API}/assets/{a.id}/authorization-status", None),
        ("GET", f"{API}/projects/{p.id}/authorizations", None),
        ("POST", f"{API}/projects/{p.id}/authorizations", authorization_body(reference="X-1")),
        ("GET", f"{API}/authorizations/{z.id}", None),
        ("PATCH", f"{API}/authorizations/{z.id}", {"authorized_party": "pwned"}),
        ("POST", f"{API}/authorizations/{z.id}/revoke", {"reason": "pwned"}),
        ("GET", f"{API}/authorizations/{z.id}/scope", None),
        ("POST", f"{API}/authorizations/{z.id}/scope", {"asset_id": str(a.id), "decision": "included"}),
        ("POST", f"{API}/authorizations/{z.id}/approve", None),
        ("GET", f"{API}/authorizations/{z.id}/approvals", None),
        ("GET", f"{API}/projects/{p.id}/scan-jobs", None),
        ("POST", f"{API}/projects/{p.id}/scan-jobs", {"asset_id": str(a.id), "profile_id": str(uuid.uuid4())}),
        ("GET", f"{API}/scan-jobs/{j.id}", None),
        ("POST", f"{API}/scan-jobs/{j.id}/rerun", None),
        ("POST", f"{API}/scan-jobs/{j.id}/cancel", None),
        ("GET", f"{API}/findings/{f.id}", None),
        ("GET", f"{API}/findings/{f.id}/occurrences", None),
        ("GET", f"{API}/findings/{f.id}/history", None),
        ("GET", f"{API}/findings/{f.id}/comments", None),
        ("POST", f"{API}/findings/{f.id}/comments", {"body": "pwned"}),
        ("PATCH", f"{API}/findings/{f.id}/status", {"status": "false_positive", "reason": "pwned"}),
        ("GET", f"{API}/assets/{a.id}/specifications", None),
        ("GET", f"{API}/assets/{a.id}/mobile-artifacts", None),
        ("POST", f"{API}/projects/{p.id}/reports/preview", {}),
        ("POST", f"{API}/projects/{p.id}/reports/pdf", {}),
        ("POST", f"{API}/projects/{p.id}/assets/{a.id}/imports/greenbone", None),
        ("PATCH", f"{API}/organization/users/{u.id}", {"is_active": False}),
    ]


@pytest.mark.parametrize("who", ["admin", "analyst", "viewer"])
def test_org_a_roles_cannot_reach_any_org_b_object(client, db, tenant_b, request, who):
    headers = request.getfixturevalue(f"{who}_headers")
    for method, path, body in _routes(tenant_b):
        r = client.request(method, path, json=body, headers=headers)
        assert r.status_code in (403, 404, 405, 415, 422), (who, method, path, r.status_code, r.text[:200])
        if who == "admin" and r.status_code not in (415, 422):
            # The Organisation Admin passes every role gate: the tenant boundary itself answers 404.
            assert r.status_code == 404, (method, path, r.status_code, r.text[:200])
        assert MARK not in r.text, (who, method, path)
    # nothing of B changed
    db.expire_all()
    assert db.get(Client, tenant_b["client"].id).name == f"{MARK} client"
    assert db.get(Project, tenant_b["project"].id) is not None
    assert db.get(Finding, tenant_b["finding"].id).status is FindingStatus.OPEN
    assert db.get(type(tenant_b["users"][UserRole.ANALYST]), tenant_b["users"][UserRole.ANALYST].id).is_active


@pytest.mark.parametrize("who", ["admin", "analyst", "viewer"])
def test_lists_never_include_org_b(client, tenant_b, request, who, project_a):
    headers = request.getfixturevalue(f"{who}_headers")
    for path in ("/clients", "/projects", "/findings?limit=200", "/findings/summary", "/dashboard/summary",
                 "/search?q=TENANT", "/notifications", f"/projects/{project_a.id}/scan-jobs"):
        r = client.get(f"{API}{path}", headers=headers)
        assert r.status_code in (200, 403), (path, r.text[:200])
        assert MARK not in r.text, (who, path)


def test_admin_lists_users_and_audit_of_own_org_only(client, tenant_b, admin_headers, admin):
    users = client.get(f"{API}/users", headers=admin_headers).json()
    assert admin.email in {u["email"] for u in users}
    assert not any(u["email"].endswith("@example.org") for u in users)
    org_users = client.get(f"{API}/organization/users", headers=admin_headers).json()
    assert {u["organization_id"] for u in org_users} == {str(admin.organization_id)}
    events = client.get(f"{API}/audit-events?limit=500", headers=admin_headers).json()
    assert all(MARK not in str(e) for e in events)
    assert not any(e["project_id"] == str(tenant_b["project"].id) for e in events)


def test_org_b_admin_sees_only_org_b(client, tenant_b, project_a):
    hb = _login(client, tenant_b["users"][UserRole.ADMIN].email)
    projects = client.get(f"{API}/projects", headers=hb).json()
    assert [p["id"] for p in projects] == [str(tenant_b["project"].id)]
    assert client.get(f"{API}/projects/{project_a.id}", headers=hb).status_code == 404
    assert client.get(f"{API}/findings/{tenant_b['finding'].id}", headers=hb).status_code == 200


def test_cannot_add_a_user_of_another_organisation_as_member(client, tenant_b, analyst, project_a, admin_headers):
    hb = _login(client, tenant_b["users"][UserRole.ADMIN].email)
    r = client.post(f"{API}/projects/{tenant_b['project'].id}/members", json={"user_id": str(analyst.id), "role": "viewer"}, headers=hb)
    assert r.status_code == 404
    r = client.post(f"{API}/projects/{project_a.id}/members",
                    json={"user_id": str(tenant_b["users"][UserRole.ANALYST].id), "role": "viewer"}, headers=admin_headers)
    assert r.status_code == 404


def test_names_and_codes_are_unique_per_organisation_only(client, db, tenant_b, admin_headers):
    # The same client name and project code as org B are free in org A (no cross-tenant 409 probe).
    r = client.post(f"{API}/clients", json={"name": f"{MARK} client"}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post(f"{API}/clients/{r.json()['id']}/projects", json={"name": "P", "code": "SHARED-CODE-1"}, headers=admin_headers)
    assert r.status_code == 201, r.text
    # ... but still unique inside one organisation.
    assert client.post(f"{API}/clients", json={"name": f"{MARK} client"}, headers=admin_headers).status_code == 409


def test_new_rows_take_the_creators_organisation(client, db, admin_headers, admin):
    cid = client.post(f"{API}/clients", json={"name": "Org A client"}, headers=admin_headers).json()["id"]
    pid = client.post(f"{API}/clients/{cid}/projects", json={"name": "Org A project"}, headers=admin_headers).json()["id"]
    assert db.get(Client, uuid.UUID(cid)).organization_id == admin.organization_id
    assert db.get(Project, uuid.UUID(pid)).organization_id == admin.organization_id


def test_project_can_never_sit_under_another_orgs_client(db, tenant_b, project_a):
    """The flush hook realigns the organisation; the composite FK backs it up."""
    p = db.get(Project, project_a.id)
    p.organization_id = tenant_b["org"].id    # try to move it
    db.commit()
    db.expire_all()
    assert db.get(Project, project_a.id).organization_id == db.get(Client, p.client_id).organization_id


# ---------------------------------------------------------------- super admin
def test_super_admin_has_no_tenant_data_access(client, tenant_b, super_admin_headers, project_a):
    for path in (f"/projects/{project_a.id}", f"/projects/{tenant_b['project'].id}", f"/findings/{tenant_b['finding'].id}",
                 "/findings", "/clients", "/projects", "/users", "/audit-events", "/organization/users"):
        r = client.get(f"{API}{path}", headers=super_admin_headers)
        # Refused, or (routes open to every signed-in user) an empty result.
        if r.status_code == 200:
            body = r.json()
            assert (body.get("items") == [] and body.get("total", 0) == 0) if isinstance(body, dict) else body == [], (path, body)
        else:
            assert r.status_code in (403, 404), (path, r.status_code)
        assert MARK not in r.text


def test_super_admin_manages_organisations(client, db, tenant_b, super_admin_headers, admin_headers):
    assert client.get(f"{API}/platform/organizations", headers=admin_headers).status_code == 403
    orgs = client.get(f"{API}/platform/organizations", headers=super_admin_headers).json()
    b = next(o for o in orgs if o["slug"] == "org-b")
    assert b["stats"]["projects"] == 1 and b["stats"]["users"] == 3 and b["stats"]["open_findings"] == 1
    assert MARK not in str(orgs)              # counts only, never names of tenant objects
    r = client.post(f"{API}/platform/organizations", json={"name": "Org C", "slug": "org-c"}, headers=super_admin_headers)
    assert r.status_code == 201
    assert client.post(f"{API}/platform/organizations", json={"name": "Dup", "slug": "org-c"},
                       headers=super_admin_headers).status_code == 409
    overview = client.get(f"{API}/platform/overview", headers=super_admin_headers).json()
    assert overview["organizations"] >= 3 and overview["projects"] >= 1


def test_suspending_an_organisation_locks_its_users_out(client, db, tenant_b, super_admin_headers):
    hb = _login(client, tenant_b["users"][UserRole.ANALYST].email)
    assert client.get(f"{API}/auth/me", headers=hb).status_code == 200
    r = client.patch(f"{API}/platform/organizations/{tenant_b['org'].id}", json={"status": "suspended"}, headers=super_admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "suspended"
    assert client.get(f"{API}/auth/me", headers=hb).status_code == 403
    r = client.post(f"{API}/auth/login", json={"email": tenant_b["users"][UserRole.ANALYST].email, "password": STRONG_PASSWORD})
    assert r.status_code == 403
    db.expire_all()
    assert db.get(Organization, tenant_b["org"].id).status is OrganizationStatus.SUSPENDED


def test_org_admin_cannot_change_own_org_status(client, admin_headers):
    assert client.patch(f"{API}/organization", json={"status": "suspended"}, headers=admin_headers).status_code == 403


def test_super_admin_cannot_be_a_member_and_has_no_org(db, super_admin):
    assert super_admin.organization_id is None
    from sqlalchemy.exc import IntegrityError
    super_admin.organization_id = auth_service.default_organization_id(db)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_audit_events_are_stamped_with_the_organisation(db, tenant_b):
    from app.models.audit_event import AuditEvent
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.project_id == tenant_b["project"].id)))
    assert events and all(e.organization_id == tenant_b["org"].id for e in events)
