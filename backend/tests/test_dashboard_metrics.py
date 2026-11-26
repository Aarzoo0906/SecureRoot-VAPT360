"""Phase 6 (master sprint, 2026-11-26): dashboard data correctness.

Super Admin platform overview: real counts only (organisations, users, active
users, pending invitations, recent organisations, 14-day administrative
activity, users per organisation), never tenant finding text. Tenant
dashboard chart endpoints under enforced RLS: one organisation's data only.
"""
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, text

from app.core.config import get_settings
from app.db import rls
from app.models.enums import UserRole
from app.models.identity import Invitation
from app.models.organization import Organization
from app.models.user import User
from tests.test_identity import dev_no_smtp  # noqa: F401  (fixture)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1"
OVERVIEW = f"{API}/platform/overview"


def _expected(db):
    now = datetime.now(UTC)
    tenant = (User.organization_id.is_not(None),)
    return {
        "organizations": db.scalar(select(func.count()).select_from(Organization)),
        "users": db.scalar(select(func.count()).select_from(User).where(*tenant)),
        "active_users": db.scalar(select(func.count()).select_from(User).where(*tenant, User.is_active.is_(True))),
        "pending_invitations": db.scalar(select(func.count()).select_from(Invitation).where(
            Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None), Invitation.expires_at > now)),
    }


def test_platform_overview_reports_real_counts(client, db, super_admin_headers, admin_headers, tenant_b, dev_no_smtp):  # noqa: F811
    client.post(f"{API}/organization/invitations", json={"email": "pending.one@example.com"}, headers=admin_headers)
    created = client.post(f"{API}/platform/organizations", json={"name": "Metrics Org", "slug": "metrics-org"},
                          headers=super_admin_headers)
    assert created.status_code == 201
    body = client.get(OVERVIEW, headers=super_admin_headers).json()
    for key, value in _expected(db).items():
        assert body[key] == value, key
    assert body["pending_invitations"] >= 1
    # (one test transaction: every row shares now(), so only membership, not order, is meaningful)
    assert "Metrics Org" in {o["name"] for o in body["recent_organizations"]}
    days = body["daily_activity"]
    assert len(days) == 14 and days == sorted(days, key=lambda d: d["day"])
    assert days[-1]["day"] == datetime.now(UTC).strftime("%Y-%m-%d") and days[-1]["organizations_created"] >= 1
    assert days[-1]["events"] >= 1                                         # organization.created is administrative
    assert any(a["event_type"] == "organization.created" for a in body["recent_activity"])
    assert not any(a["event_type"].startswith(("worker.", "scan_job.")) for a in body["recent_activity"])
    by_org = {o["name"]: o for o in body["users_by_organization"]}
    assert by_org[tenant_b["org"].name]["users"] == db.scalar(
        select(func.count()).select_from(User).where(User.organization_id == tenant_b["org"].id))
    assert tenant_b["finding"].title not in str(body)                       # no tenant finding text


def test_platform_overview_for_an_empty_platform_section(client, db, super_admin_headers):
    body = client.get(OVERVIEW, headers=super_admin_headers).json()
    assert all(d["events"] >= 0 and d["organizations_created"] >= 0 for d in body["daily_activity"])
    assert isinstance(body["recent_activity"], list) and isinstance(body["users_by_organization"], list)


@pytest.mark.parametrize("who", ["admin_headers", "analyst_headers", "viewer_headers"])
def test_platform_overview_is_super_admin_only(client, request, who):
    assert client.get(OVERVIEW, headers=request.getfixturevalue(who)).status_code == 403


def test_platform_overview_under_enforced_rls(client, db, super_admin_headers, monkeypatch):
    expected = _expected(db)
    db.commit()
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    rls.preset_context(db, organization_id=None, scope="auth")
    r = client.get(OVERVIEW, headers=super_admin_headers)
    assert r.status_code == 200, r.text
    assert db.execute(text("SELECT current_user")).scalar() == "vapt360_app"
    assert r.json()["users"] == expected["users"] and r.json()["organizations"] == expected["organizations"]


CHART_ENDPOINTS = ["/dashboard/summary", "/dashboard/finding-trends", "/dashboard/scan-activity",
                   "/dashboard/asset-severity", "/dashboard/projects", "/dashboard/top-vulnerabilities",
                   "/dashboard/recent-activity", "/dashboard/scanner-health"]


@pytest.mark.parametrize("endpoint", CHART_ENDPOINTS)
def test_tenant_dashboard_endpoints_work_under_rls_and_never_mix_organisations(
        client, db, admin_headers, tenant_b, endpoint, monkeypatch):  # noqa: F811
    db.commit()
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    rls.preset_context(db, organization_id=None, scope="auth")
    r = client.get(f"{API}{endpoint}", headers=admin_headers)
    assert r.status_code == 200, (endpoint, r.text[:200])
    text_ = r.text
    assert tenant_b["finding"].title not in text_ and str(tenant_b["project"].id) not in text_
    assert db.execute(text("SELECT current_user")).scalar() == "vapt360_app"


def test_dashboard_counts_one_finding_once_despite_repeated_occurrences(client, admin_headers, tenant_b):  # noqa: F811
    """The summary counts findings (unique issues), never their occurrences."""
    from tests.conftest import _login
    hb = _login(client, tenant_b["users"][UserRole.ADMIN].email)
    body = client.get(f"{API}/dashboard/summary", headers=hb).json()
    assert body["findings_total"] == 1                                     # tenant B has exactly one finding


def test_platform_audit_events_filter_by_exact_event_type(client, super_admin_headers):
    client.post(f"{API}/platform/organizations", json={"name": "Audit Filter Org", "slug": "audit-filter-org"},
                headers=super_admin_headers)
    rows = client.get(f"{API}/platform/audit-events", params={"event_type": "organization.created"},
                      headers=super_admin_headers).json()
    assert rows and all(r["event_type"] == "organization.created" for r in rows)
    assert client.get(f"{API}/platform/audit-events", params={"event_type": "bad type!"},
                      headers=super_admin_headers).status_code == 422
