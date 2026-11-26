"""Dashboard summary (real counts, membership-filtered) and the public
registration-status endpoint."""
from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.finding import Finding
from tests.test_project_membership import _headers, world  # noqa: F401  (fixture)

API = "/api/v1"
SUMMARY = f"{API}/dashboard/summary"


def test_summary_requires_authentication(client):
    assert client.get(SUMMARY).status_code == 401


def test_summary_counts_only_visible_projects(db, client, world, admin_headers):
    pa, pb = world["pa"], world["pb"]
    a_findings = db.scalar(select(func.count(Finding.id)).where(Finding.project_id == pa.id))
    a_assets = db.scalar(select(func.count(Asset.id)).where(Asset.project_id == pa.id))
    b_assets = db.scalar(select(func.count(Asset.id)).where(Asset.project_id == pb.id))
    assert a_findings >= 1

    alice = client.get(SUMMARY, headers=_headers(client, world["alice"])).json()     # analyst, member of A
    assert alice["projects"] == 1 and alice["assets"] == a_assets and alice["findings_total"] == a_findings
    assert alice["scans_total"] == 1 and alice["scans_by_status"]["completed"] == 1
    assert [j["id"] for j in alice["recent_jobs"]] == [str(world["job"].id)]
    assert alice["recent_jobs"][0]["project_name"] == pa.name and alice["recent_jobs"][0]["asset_target"] == world["a_asset"].target

    bob = client.get(SUMMARY, headers=_headers(client, world["bob"])).json()         # analyst, member of B only
    assert bob["projects"] == 1 and bob["assets"] == b_assets and bob["findings_total"] == 0
    assert bob["scans_total"] == 0 and bob["recent_jobs"] == []

    admin = client.get(SUMMARY, headers=admin_headers).json()                       # operator: everything
    assert admin["projects"] >= 2 and admin["assets"] >= a_assets + b_assets and admin["findings_total"] >= a_findings


def test_viewers_get_figures_of_their_assigned_projects_only(client, world):
    """Task 4 (2026-11-25): viewer members see asset and scan figures of the
    projects they are assigned to; nothing of other projects."""
    carol = client.get(SUMMARY, headers=_headers(client, world["carol"])).json()     # analyst globally, viewer on A
    assert carol["findings_total"] >= 1 and carol["recent_jobs"] is not None
    victor = client.get(SUMMARY, headers=_headers(client, world["victor"])).json()   # global viewer, member of B only
    assert victor["projects"] == 1 and victor["findings_total"] == 0                  # A's finding never counted
    assert victor["assets"] == 1                                                     # B's single asset, not A's two
    assert victor["scans_total"] == 0 and victor["recent_jobs"] == []                # A's job never shown


def test_active_and_critical_counts_follow_status(db, client, world, admin_headers):
    f = world["finding"]
    f.severity = "critical"; db.commit()
    before = client.get(SUMMARY, headers=_headers(client, world["alice"])).json()
    assert before["findings_active"] >= 1 and before["findings_active_critical"] >= 1
    r = client.patch(f"{API}/findings/{f.id}/status", json={"status": "false_positive", "reason": "verified benign in lab"},
                     headers=_headers(client, world["alice"]))
    assert r.status_code == 200, r.text
    after = client.get(SUMMARY, headers=_headers(client, world["alice"])).json()
    assert after["findings_active_critical"] == before["findings_active_critical"] - 1
    assert after["findings_total"] == before["findings_total"]


def test_summary_carries_no_finding_text(client, world):
    body = client.get(SUMMARY, headers=_headers(client, world["alice"])).json()
    assert "Project A only finding" not in str(body) and "SECRET-A" not in str(body)


# --------------------------------------------------------------------------
# Registration status (public)
# --------------------------------------------------------------------------
def test_registration_status_is_closed(client):
    """Invitation-only onboarding (2026-11-26): the sign-up page is told it is closed."""
    r = client.get(f"{API}/auth/registration")
    assert r.status_code == 200 and r.json() == {"enabled": False}
    r = client.post(f"{API}/auth/register", json={"email": "new@example.com", "full_name": "New", "password": "Correct-Horse-Battery-9"})
    assert r.status_code == 403


def test_new_account_sees_nothing_until_added_to_a_project(client, db):
    from app.services import auth_service
    body = {"email": "fresh.analyst@example.com", "password": "Correct-Horse-Battery-9"}
    auth_service.register_user(db, organization_id=auth_service.default_organization_id(db), full_name="Fresh Analyst", **body)
    token = client.post(f"{API}/auth/login", json=body).json()["access_token"]
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["email"] == body["email"] and me["role"] == "analyst"
    summary = client.get(SUMMARY, headers={"Authorization": f"Bearer {token}"}).json()
    assert summary["projects"] == 0 and summary["findings_total"] == 0


# --------------------------------------------------------------------------
# Change password (Settings page)
# --------------------------------------------------------------------------
from tests.conftest import STRONG_PASSWORD  # noqa: E402

CHANGE = f"{API}/auth/change-password"


def _login(client, email, password):
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def test_change_password_requires_the_current_one(client, analyst, analyst_headers):
    assert client.post(CHANGE, json={"current_password": STRONG_PASSWORD, "new_password": "Brand-New-Password-7"}).status_code == 401
    r = client.post(CHANGE, json={"current_password": "Wrong-Password-123", "new_password": "Brand-New-Password-7"}, headers=analyst_headers)
    assert r.status_code == 400 and "incorrect" in r.json()["detail"]
    assert _login(client, analyst.email, STRONG_PASSWORD).status_code == 200      # unchanged


def test_change_password_enforces_rules_and_rotates(db, client, analyst, analyst_headers):
    for weak in ("short-1A", "onlylowercaseletterhere", " Leading-space-123"):
        assert client.post(CHANGE, json={"current_password": STRONG_PASSWORD, "new_password": weak}, headers=analyst_headers).status_code == 422
    same = client.post(CHANGE, json={"current_password": STRONG_PASSWORD, "new_password": STRONG_PASSWORD}, headers=analyst_headers)
    assert same.status_code == 400 and "differ" in same.json()["detail"]
    assert client.post(CHANGE, json={"current_password": STRONG_PASSWORD, "new_password": "Brand-New-Password-7",
                                     "role": "admin"}, headers=analyst_headers).status_code == 422          # extra fields refused
    ok = client.post(CHANGE, json={"current_password": STRONG_PASSWORD, "new_password": "Brand-New-Password-7"}, headers=analyst_headers)
    assert ok.status_code == 200 and ok.json()["access_token"]
    # Session revocation: the token used for the change is dead, the returned one works.
    assert client.get(f"{API}/auth/me", headers=analyst_headers).status_code == 401
    fresh = {"Authorization": f"Bearer {ok.json()['access_token']}"}
    assert client.get(f"{API}/auth/me", headers=fresh).status_code == 200
    assert _login(client, analyst.email, STRONG_PASSWORD).status_code == 401
    assert _login(client, analyst.email, "Brand-New-Password-7").status_code == 200
    from app.models.audit_event import AuditEvent
    ev = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "user.password_changed")).all()
    assert ev and ev[-1].actor_id == analyst.id and "Brand-New" not in str(ev[-1].metadata_) + ev[-1].detail


def test_change_password_is_rate_limited(client, analyst, analyst_headers):
    codes = [client.post(CHANGE, json={"current_password": "Wrong-Password-123", "new_password": "Brand-New-Password-7"},
                         headers=analyst_headers).status_code for _ in range(6)]
    assert codes[:5] == [400] * 5 and codes[5] == 429


def test_password_change_ends_every_other_session(client, analyst):
    other_tab = {"Authorization": f"Bearer {_login(client, analyst.email, STRONG_PASSWORD).json()['access_token']}"}
    this_tab = {"Authorization": f"Bearer {_login(client, analyst.email, STRONG_PASSWORD).json()['access_token']}"}
    assert client.get(f"{API}/auth/me", headers=other_tab).status_code == 200
    r = client.post(CHANGE, json={"current_password": STRONG_PASSWORD, "new_password": "Brand-New-Password-7"}, headers=this_tab)
    assert r.status_code == 200
    for headers in (other_tab, this_tab):
        assert client.get(f"{API}/auth/me", headers=headers).status_code == 401
    new_login = _login(client, analyst.email, "Brand-New-Password-7").json()["access_token"]
    assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {new_login}"}).status_code == 200


def test_token_without_password_claim_dies_once_a_password_is_changed(db, client, analyst):
    from datetime import UTC, datetime
    from app.core.security import create_access_token
    legacy, _ = create_access_token(str(analyst.id))          # pwd=0, like tokens issued before this change
    assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {legacy}"}).status_code == 200
    analyst.password_changed_at = datetime.now(UTC); db.commit()
    assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {legacy}"}).status_code == 401
