"""Row-level security context per transaction (2026-11-23, migration c3f9a7d2e5b8).

Every transaction of a session gets, via the `after_begin` event:

    SET LOCAL ROLE <DB_SESSION_ROLE>                -- only when configured
    set_config('app.org_id', <org or ''>, true)     -- transaction-local
    set_config('app.scope',  <scope>,     true)

The context lives in `session.info["rls"]` and is re-applied at the start of
EVERY transaction, so services that commit in the middle of a request keep
the same tenant context (SET LOCAL alone would be lost at the first commit).
Nothing uses plain SET, so pooled connections never carry context over.

Scopes: 'auth' (default for a request until the user is known: may read
users/organisations only), 'tenant' (an organisation user), 'platform'
(super admin: organisations and users, never assessment data), 'none'.

The application role (vapt360_app) is not the table owner and has no
BYPASSRLS, so the policies apply to it. When DB_SESSION_ROLE is unset (local
development as the owner, the test suite's fixture sessions) the context is
still set but RLS is bypassed by ownership; tests/test_rls.py exercises the
policies explicitly under the application role.
"""
from __future__ import annotations

import contextvars
import re
import uuid

from sqlalchemy import event, text
from sqlalchemy.orm import Session

_ROLE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_installed = False
# 'worker' (migration f9b2d6e4a8c3): the scanner worker's queue phase. Its
# policies exist only for the vapt360_worker role: SELECT/UPDATE scan_jobs and
# INSERT platform audit events, nothing else.
SCOPES = ("auth", "tenant", "platform", "worker", "none")

# The organisation of the job the worker is executing in this thread. Read by
# worker-side loaders that open their own session (e.g. the APK loader).
_job_org: contextvars.ContextVar[uuid.UUID | None] = contextvars.ContextVar("vapt360_job_org", default=None)


def preset_context(db: Session, *, organization_id: uuid.UUID | None, scope: str) -> Session:
    """Set the context on a new session before its first transaction."""
    if scope not in SCOPES:
        raise ValueError(f"unknown RLS scope {scope!r}")
    db.info["rls"] = {"org": str(organization_id) if organization_id else "", "scope": scope}
    return db


def worker_session(factory):
    """A session in the worker's queue scope (liveness, lease renewal, cancellation checks)."""
    return preset_context(factory(), organization_id=None, scope="worker")


def job_organization(db: Session, job_id: uuid.UUID) -> uuid.UUID | None:
    """Organisation of a scan job, via the SECURITY DEFINER lookup (one UUID, no rows)."""
    return db.scalar(text("SELECT scan_job_organization(:job)"), {"job": job_id})


def set_job_org(organization_id: uuid.UUID | None) -> contextvars.Token:
    return _job_org.set(organization_id)


def reset_job_org(token: contextvars.Token) -> None:
    _job_org.reset(token)


def current_job_org() -> uuid.UUID | None:
    return _job_org.get()


def set_context(db: Session, *, organization_id: uuid.UUID | None, scope: str) -> None:
    """Record the tenant context and apply it to the current transaction now."""
    if scope not in SCOPES:
        raise ValueError(f"unknown RLS scope {scope!r}")
    ctx = db.info.setdefault("rls", {})
    ctx["org"] = str(organization_id) if organization_id else ""
    ctx["scope"] = scope
    if db.in_transaction() and _enforced():
        _apply_settings(db.connection(), ctx)


def apply_platform_scope(db: Session) -> None:
    """Send the session's recorded 'platform' context to the CURRENT transaction,
    in owner mode too (where _after_begin sends nothing), for scope-gated
    SECURITY DEFINER functions such as platform_user_projects() (migration
    d5f7a9c1e3b2). It never establishes platform scope: only authentication of
    a super admin records it (app/api/deps.py); any other session is refused.
    The settings are transaction-local, so they end with this transaction."""
    ctx = db.info.get("rls") or {}
    if ctx.get("scope") != "platform" or ctx.get("org"):
        raise RuntimeError("platform scope is not established for this session")
    _apply_settings(db.connection(), ctx)


def _apply_settings(connection, ctx: dict) -> None:
    connection.execute(text("SELECT set_config('app.org_id', :org, true), set_config('app.scope', :scope, true)"),
                       {"org": ctx.get("org", ""), "scope": ctx.get("scope", "none")})


def _after_begin(session: Session, transaction, connection) -> None:  # noqa: ARG001
    from app.core.config import get_settings

    role = get_settings().db_session_role
    if not role:
        # Connected as the table owner: RLS is bypassed and the settings would
        # be ignored, so no SQL is sent (the context stays in session.info).
        return
    if not _ROLE.match(role):
        raise RuntimeError("DB_SESSION_ROLE is not a valid role name")
    connection.execute(text(f"SET LOCAL ROLE {role}"))
    ctx = session.info.get("rls")
    if ctx is not None:
        _apply_settings(connection, ctx)


def _enforced() -> bool:
    from app.core.config import get_settings

    return bool(get_settings().db_session_role)


def install() -> None:
    global _installed
    if not _installed:
        event.listen(Session, "after_begin", _after_begin)
        _installed = True
