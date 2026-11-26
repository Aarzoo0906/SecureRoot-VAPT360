"""Final sprint Day 1: global search, notifications, and an authorization
sweep over every API route."""
import re
import uuid

import pytest

from app.main import app
from app.models.enums import ScanStatus, Severity
from tests.test_project_membership import _headers, world  # noqa: F401  (fixture)

API = "/api/v1"
PUBLIC = {("POST", "/api/v1/auth/login"), ("POST", "/api/v1/auth/register"), ("GET", "/api/v1/auth/registration"),
          # 2026-11-23: deliberately unauthenticated (token in the body / httpOnly
          # cookie + CSRF header), each rate limited.
          ("POST", "/api/v1/auth/refresh"), ("POST", "/api/v1/auth/password-reset/request"),
          ("POST", "/api/v1/auth/password-reset/confirm"), ("POST", "/api/v1/auth/invitations/preview"),
          ("POST", "/api/v1/auth/invitations/accept")}


# --------------------------------------------------------------------------
# Authorization sweep: every route requires a token unless deliberately public
# --------------------------------------------------------------------------
def _routes():
    for path, ops in app.openapi()["paths"].items():
        if not path.startswith(API):
            continue
        for method in ops:
            yield method.upper(), path


def test_route_inventory_is_not_empty():
    assert len(list(_routes())) > 60


@pytest.mark.parametrize("method,path", sorted(_routes()))
def test_every_route_requires_authentication(client, method, path):
    url = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)
    r = client.request(method, url, json={} if method in ("POST", "PATCH", "PUT") else None)
    if (method, path) in PUBLIC:
        assert r.status_code != 401, (method, path)
    else:
        assert r.status_code == 401, (method, path, r.status_code)


def test_garbage_and_wrong_scheme_tokens_are_refused(client):
    for header in ({"Authorization": "Bearer not.a.jwt"}, {"Authorization": "Basic Zm9vOmJhcg=="}, {"Authorization": "Bearer "}):
        assert client.get(f"{API}/auth/me", headers=header).status_code == 401


# --------------------------------------------------------------------------
# Search
# --------------------------------------------------------------------------
def test_search_is_scoped_to_visible_projects(client, world, admin_headers):
    alice, bob = _headers(client, world["alice"]), _headers(client, world["bob"])
    a_hits = client.get(f"{API}/search", params={"q": "Project A only"}, headers=alice).json()["results"]
    assert any(h["kind"] == "finding" and h["id"] == str(world["finding"].id) for h in a_hits)
    assert client.get(f"{API}/search", params={"q": "Project A only"}, headers=bob).json()["results"] == []
    assets = client.get(f"{API}/search", params={"q": "web.a.example"}, headers=bob).json()["results"]
    assert assets == []                                                    # A's asset invisible to B's member
    admin_hits = client.get(f"{API}/search", params={"q": "web.a.example"}, headers=admin_headers).json()["results"]
    assert any(h["kind"] == "asset" for h in admin_hits)


def test_search_for_viewers_is_limited_to_assigned_projects(client, world):
    """Task 4 (2026-11-25): a viewer member finds the assets of their assigned
    project (B) and never anything of a project they are not assigned to (A)."""
    victor = _headers(client, world["victor"])                             # global viewer, member of B only
    hits = client.get(f"{API}/search", params={"q": "web.b.example"}, headers=victor).json()["results"]
    assert any(h["kind"] == "asset" and h["id"] == str(world["b_asset"].id) for h in hits)
    assert all(h["project_id"] in (None, str(world["pb"].id)) for h in hits)
    for q in ("web.a.example", "Project A only", "A-world"):
        a_hits = client.get(f"{API}/search", params={"q": q}, headers=victor).json()["results"]
        assert all(h.get("project_id") != str(world["pa"].id) for h in a_hits), q
        assert not any(h["kind"] in ("asset", "finding") for h in a_hits), q


def test_search_input_is_bounded_and_wildcards_are_literal(client, world, admin_headers):
    assert client.get(f"{API}/search", params={"q": "a"}, headers=admin_headers).status_code == 422
    assert client.get(f"{API}/search", params={"q": "x" * 101}, headers=admin_headers).status_code == 422
    for wild in ("%%", "__", "%_"):
        assert client.get(f"{API}/search", params={"q": wild}, headers=admin_headers).json()["results"] == []


# --------------------------------------------------------------------------
# Notifications
# --------------------------------------------------------------------------
def test_notifications_show_finished_jobs_and_new_findings_of_member_projects(db, client, world):
    alice = _headers(client, world["alice"])
    job = world["job"]
    job.finished_at = job.finished_at or __import__("datetime").datetime.now(__import__("datetime").UTC)
    job.outcome = "succeeded"; db.commit()
    world["finding"].severity = Severity.CRITICAL; db.commit()
    body = client.get(f"{API}/notifications", headers=alice).json()
    kinds = {n["kind"] for n in body["items"]}
    assert "job_completed" in kinds and "finding_new" in kinds and body["window_days"] == 7
    crit = next(n for n in body["items"] if n["kind"] == "finding_new")
    assert crit["severity"] == "critical" and crit["link_page"] == "vulnerabilities" and crit["link_id"] == str(world["finding"].id)
    bob = client.get(f"{API}/notifications", headers=_headers(client, world["bob"])).json()
    assert bob["items"] == []                                              # nothing from project A


def test_failed_and_partial_jobs_are_flagged(db, client, world):
    import datetime as dt
    job = world["job"]
    job.status, job.outcome, job.finished_at = ScanStatus.COMPLETED, "partial", dt.datetime.now(dt.UTC); db.commit()
    item = next(n for n in client.get(f"{API}/notifications", headers=_headers(client, world["alice"])).json()["items"]
                if n["kind"] == "job_completed")
    assert item["title"] == "Scan completed (partial)" and item["severity"] == "warning"


def test_viewer_notifications_cover_only_assigned_projects(db, client, world):
    """Task 4 (2026-11-25): viewers get the same kinds of events as analysts,
    but only for projects they are members of. The finished job is in A;
    victor is a viewer of B only, carol a viewer of A."""
    import datetime as dt
    world["job"].finished_at = dt.datetime.now(dt.UTC); db.commit()
    victor = client.get(f"{API}/notifications", headers=_headers(client, world["victor"])).json()
    assert all(n["project_id"] == str(world["pb"].id) for n in victor["items"])
    carol = client.get(f"{API}/notifications", headers=_headers(client, world["carol"])).json()
    assert any(n["kind"] == "job_completed" for n in carol["items"])
    assert all(n["project_id"] == str(world["pa"].id) for n in carol["items"])


def test_unread_count_uses_the_clients_last_read_time(db, client, world):
    import datetime as dt
    world["finding"].severity = Severity.HIGH; db.commit()
    alice = _headers(client, world["alice"])
    assert client.get(f"{API}/notifications/count", headers=alice).json()["unread"] >= 1
    future = (dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)).isoformat()
    assert client.get(f"{API}/notifications/count", params={"since": future}, headers=alice).json()["unread"] == 0
