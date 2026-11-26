"""Task 6 (master sprint, 2026-11-26): multi-user, multi-organisation workflow.

One scenario from the Super Admin to employees, entirely through the API, on
the guarded test database (never the development workspace):

Super Admin creates organisation C → invites its first Organisation Admin →
the admin accepts and signs in → creates a client and two projects → invites
two Analysts and two Viewers with project access → all accept → each reaches
exactly their projects → access is revoked, roles change, an account is
deactivated, invitations expire and are revoked → organisation C never sees
another organisation's users, projects, findings, scan jobs or invitations,
and nothing it does reaches them. Audit events carry actor, target,
organisation and time, and never a token.
"""
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.enums import UserRole
from app.models.identity import Invitation
from tests.conftest import STRONG_PASSWORD, _login
from tests.test_identity import _token, dev_no_smtp  # noqa: F401  (fixture)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1"


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text[:300])
    return r.json()


def _accept(client, url, name):
    return client.post(f"{API}/auth/invitations/accept",
                       json={"token": _token(url), "full_name": name, "password": STRONG_PASSWORD})


@pytest.fixture
def org_c(client, db, super_admin_headers, dev_no_smtp):  # noqa: F811
    org = _ok(client.post(f"{API}/platform/organizations", json={"name": "Workflow Org C", "slug": "workflow-org-c"},
                          headers=super_admin_headers), 201)
    inv = _ok(client.post(f"{API}/platform/organizations/{org['id']}/invitations",
                          json={"email": "admin.c@example.com", "role": "admin", "full_name": "Admin C"},
                          headers=super_admin_headers), 201)
    assert inv["emailed"] is False and inv["dev_invite_url"]          # development link, never "emailed"
    _ok(_accept(client, inv["dev_invite_url"], "Admin C"), 201)
    admin = _login(client, "admin.c@example.com")
    me = _ok(client.get(f"{API}/auth/me", headers=admin))
    assert me["role"] == "admin" and me["organization_id"] == org["id"]
    cl = _ok(client.post(f"{API}/clients", json={"name": "Client C"}, headers=admin), 201)
    p1 = _ok(client.post(f"{API}/clients/{cl['id']}/projects", json={"name": "C Project One"}, headers=admin), 201)
    p2 = _ok(client.post(f"{API}/clients/{cl['id']}/projects", json={"name": "C Project Two"}, headers=admin), 201)
    people = {}
    plan = {"ana1": ("analyst", [(p1, "analyst")]), "ana2": ("analyst", [(p1, "analyst"), (p2, "viewer")]),
            "vic1": ("viewer", [(p1, "viewer")]), "vic2": ("viewer", [(p1, "viewer"), (p2, "viewer")])}
    for key, (role, grants) in plan.items():
        r = _ok(client.post(f"{API}/organization/invitations", headers=admin, json={
            "email": f"{key}.c@example.com", "role": role, "full_name": key.upper(),
            "project_access": [{"project_id": p["id"], "role": g} for p, g in grants]}), 201)
        _ok(_accept(client, r["dev_invite_url"], key.upper()), 201)
        people[key] = _login(client, f"{key}.c@example.com")
    return {"org": org, "admin": admin, "client": cl, "p1": p1, "p2": p2, "people": people}


def _can_read(client, headers, project):
    return client.get(f"{API}/projects/{project['id']}", headers=headers).status_code == 200


def test_employees_reach_exactly_their_projects(client, org_c):
    c, ppl = org_c, org_c["people"]
    assert _can_read(client, c["admin"], c["p1"]) and _can_read(client, c["admin"], c["p2"])
    assert _can_read(client, ppl["ana1"], c["p1"]) and not _can_read(client, ppl["ana1"], c["p2"])
    assert _can_read(client, ppl["ana2"], c["p1"]) and _can_read(client, ppl["ana2"], c["p2"])
    assert _can_read(client, ppl["vic1"], c["p1"]) and not _can_read(client, ppl["vic1"], c["p2"])
    assert _can_read(client, ppl["vic2"], c["p2"])
    # Viewers read but never change project data; analysts cannot administer.
    assert client.patch(f"{API}/projects/{c['p1']['id']}", json={"name": "x"}, headers=ppl["vic1"]).status_code == 403
    assert client.get(f"{API}/organization/users", headers=ppl["ana1"]).status_code == 403
    assert client.post(f"{API}/organization/invitations", json={"email": "z@example.com"}, headers=ppl["ana2"]).status_code == 403
    # Team Members: everyone with project counts; invited by the admin.
    rows = {u["email"]: u for u in _ok(client.get(f"{API}/organization/users", headers=c["admin"]))}
    assert rows["ana2.c@example.com"]["project_count"] == 2 and rows["vic1.c@example.com"]["project_count"] == 1
    assert rows["ana1.c@example.com"]["invited_by_email"] == "admin.c@example.com"
    first = rows["admin.c@example.com"]                                  # invited by the platform team:
    assert first["invited_by_name"] == "SecureRoot platform" and first["invited_by_email"] is None   # no operator e-mail


def test_organisations_are_separated_both_ways(client, org_c, tenant_b, admin_headers, project_a):  # noqa: F811
    c, b = org_c, tenant_b
    for path in (f"/projects/{b['project'].id}", f"/clients/{b['client'].id}", f"/findings/{b['finding'].id}",
                 f"/scan-jobs/{b['job'].id}", f"/projects/{project_a.id}"):
        assert client.get(f"{API}{path}", headers=c["admin"]).status_code == 404, path
    assert client.patch(f"{API}/projects/{b['project'].id}", json={"name": "pwned"}, headers=c["admin"]).status_code == 404
    emails = {u["email"] for u in _ok(client.get(f"{API}/organization/users", headers=c["admin"]))}
    assert emails == {"admin.c@example.com", "ana1.c@example.com", "ana2.c@example.com", "vic1.c@example.com", "vic2.c@example.com"}
    assert all(i["organization_id"] == c["org"]["id"] for i in _ok(client.get(f"{API}/organization/invitations", headers=c["admin"])))
    assert _ok(client.get(f"{API}/findings", headers=c["admin"]))["total"] == 0
    # ...and the other way round: the default organisation's admin sees nothing of C.
    assert client.get(f"{API}/projects/{c['p1']['id']}", headers=admin_headers).status_code == 404
    assert "admin.c@example.com" not in str(_ok(client.get(f"{API}/organization/users", headers=admin_headers)))
    user_c = next(u for u in _ok(client.get(f"{API}/organization/users", headers=c["admin"])) if u["email"] == "ana1.c@example.com")
    assert client.patch(f"{API}/organization/users/{user_c['id']}", json={"is_active": False}, headers=admin_headers).status_code == 404


def test_access_revocation_role_change_and_deactivation(client, db, org_c):
    c, ppl = org_c, org_c["people"]
    users = {u["email"]: u for u in _ok(client.get(f"{API}/organization/users", headers=c["admin"]))}
    ana1 = users["ana1.c@example.com"]["id"]
    assert client.delete(f"{API}/projects/{c['p1']['id']}/members/{ana1}", headers=c["admin"]).status_code in (200, 204)
    assert not _can_read(client, ppl["ana1"], c["p1"])                    # membership removed: no access at once
    ana2 = users["ana2.c@example.com"]["id"]
    _ok(client.patch(f"{API}/organization/users/{ana2}", json={"role": "viewer"}, headers=c["admin"]))
    assert client.patch(f"{API}/projects/{c['p1']['id']}", json={"name": "y"}, headers=ppl["ana2"]).status_code == 403
    vic1 = users["vic1.c@example.com"]["id"]
    _ok(client.patch(f"{API}/organization/users/{vic1}", json={"is_active": False}, headers=c["admin"]))
    assert client.get(f"{API}/auth/me", headers=ppl["vic1"]).status_code == 401      # sessions end immediately
    assert client.post(f"{API}/auth/login", json={"email": "vic1.c@example.com", "password": STRONG_PASSWORD}).status_code == 403
    # The last Organisation Admin cannot be removed; the admin cannot demote themselves.
    me = _ok(client.get(f"{API}/auth/me", headers=c["admin"]))
    assert client.patch(f"{API}/organization/users/{me['id']}", json={"role": "analyst"}, headers=c["admin"]).status_code == 409


def test_invitation_lifecycle_in_the_new_organisation(client, db, org_c):
    c = org_c
    inv = _ok(client.post(f"{API}/organization/invitations", json={"email": "late@example.com", "role": "viewer"},
                          headers=c["admin"]), 201)
    assert client.post(f"{API}/organization/invitations", json={"email": "late@example.com", "role": "viewer"},
                       headers=c["admin"]).status_code == 409                           # one open link per address
    row = db.get(Invitation, inv["invitation"]["id"])
    row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    assert _accept(client, inv["dev_invite_url"], "Late").status_code in (400, 404, 409, 410)     # expired
    resent = _ok(client.post(f"{API}/organization/invitations/{inv['invitation']['id']}/resend", headers=c["admin"]))
    _ok(client.post(f"{API}/organization/invitations/{inv['invitation']['id']}/revoke", headers=c["admin"]))
    assert _accept(client, resent["dev_invite_url"], "Late").status_code in (400, 404, 409, 410)  # revoked
    assert _accept(client, resent["dev_invite_url"], "Late").status_code in (400, 404, 409, 410)  # still single-use/closed


def test_audit_trail_has_actor_target_organisation_and_no_secrets(client, db, org_c):
    org_id = org_c["org"]["id"]
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.organization_id == org_id)))
    types = {e.event_type for e in events}
    assert {"invitation.created", "invitation.accepted", "user.created", "project.member_added"} <= types
    created = [e for e in events if e.event_type == "user.created"]
    assert len(created) == 5 and all(e.actor_id and e.metadata_["user_id"] and e.occurred_at for e in created)
    platform = list(db.scalars(select(AuditEvent).where(AuditEvent.organization_id.is_(None),
                                                       AuditEvent.event_type.in_(["organization.created",
                                                                                  "platform.invitation_created"]))))
    assert any(e.metadata_.get("organization_id") == org_id for e in platform)
    blob = " ".join(f"{e.detail} {e.metadata_}" for e in events + platform)
    assert "token=" not in blob and STRONG_PASSWORD not in blob and "$argon2" not in blob
    assert db.scalar(select(Invitation).where(Invitation.email == "admin.c@example.com")).token_hash.isalnum()
    assert not any(e.organization_id == org_id for e in db.scalars(select(AuditEvent).where(
        AuditEvent.actor_type == "user", AuditEvent.event_type == "user.created",
        AuditEvent.metadata_["role"].astext == UserRole.SUPER_ADMIN.value)))
