"""Phase 5 (master sprint, 2026-11-26): role permissions over EVERY route.

The route inventory comes from the OpenAPI document, so a new route is
covered automatically. Path parameters are random UUIDs, so a request can
only succeed if the route performs a write (or reveals data) without an
adequate role check — a 2xx here is a permission bug. Backend authorization
is what is tested; frontend hiding is never relied on.
"""
import re
import uuid

import pytest

from app.main import app

WRITE = {"post", "put", "patch", "delete"}

# Self-service actions every signed-in user may take on their OWN account.
SELF_SERVICE = {
    ("post", "/api/v1/auth/logout"), ("post", "/api/v1/auth/refresh"), ("post", "/api/v1/auth/password"),
    ("post", "/api/v1/auth/change-password"), ("patch", "/api/v1/users/me"), ("put", "/api/v1/users/me"),
}
PUBLIC_WRITES_PREFIX = ("/api/v1/auth/",)   # login, invitation accept, password reset: unauthenticated by design


def _routes():
    for path, ops in app.openapi()["paths"].items():
        if not path.startswith("/api/v1/"):
            continue
        for method in ops:
            yield method, path


def _url(path: str) -> str:
    return re.sub(r"\{[^}]+\}", lambda m: "greenbone" if m.group(0) == "{kind}" else str(uuid.uuid4()), path)


def _call(client, method, path, headers):
    kwargs = {"headers": headers}
    if method in WRITE:
        kwargs["json"] = {}
    return client.request(method.upper(), _url(path), **kwargs)


WRITES = sorted((m, p) for m, p in _routes() if m in WRITE and not p.startswith(PUBLIC_WRITES_PREFIX) and (m, p) not in SELF_SERVICE)
ADMIN_ONLY_PREFIXES = ("/api/v1/organization/users", "/api/v1/organization/invitations", "/api/v1/audit-events")
PLATFORM = sorted((m, p) for m, p in _routes() if p.startswith("/api/v1/platform/"))


def test_inventory_is_complete():
    assert len(WRITES) > 40 and len(PLATFORM) >= 15


@pytest.mark.parametrize("method,path", WRITES)
def test_viewer_can_never_write(client, viewer_headers, method, path):
    r = _call(client, method, path, viewer_headers)
    assert r.status_code in (400, 403, 404, 405, 409, 415, 422), (method, path, r.status_code, r.text[:200])
    assert not 200 <= r.status_code < 300


@pytest.mark.parametrize("method,path", sorted((m, p) for m, p in _routes() if p.startswith(ADMIN_ONLY_PREFIXES)
                                               or (p == "/api/v1/organization" and m in WRITE)))
@pytest.mark.parametrize("who", ["analyst_headers", "viewer_headers"])
def test_analysts_and_viewers_cannot_administer_the_organisation(client, request, who, method, path):
    r = _call(client, method, path, request.getfixturevalue(who))
    assert r.status_code == 403, (who, method, path, r.status_code)


@pytest.mark.parametrize("method,path", PLATFORM)
@pytest.mark.parametrize("who", ["admin_headers", "analyst_headers", "viewer_headers"])
def test_only_the_super_admin_reaches_platform_routes(client, request, who, method, path):
    r = _call(client, method, path, request.getfixturevalue(who))
    assert r.status_code == 403, (who, method, path, r.status_code)


TENANT_READS = sorted((m, p) for m, p in _routes() if m == "get" and not p.startswith(
    ("/api/v1/platform/", "/api/v1/auth/", "/api/v1/users/me", "/api/v1/health", "/api/v1/workers")))


@pytest.mark.parametrize("method,path", [r for r in TENANT_READS if "{" in r[1]])
def test_super_admin_has_no_implicit_tenant_access(client, super_admin_headers, method, path):
    """A super admin never reads an organisation's resources through tenant routes."""
    r = _call(client, method, path, super_admin_headers)
    assert r.status_code in (403, 404, 422), (method, path, r.status_code)
