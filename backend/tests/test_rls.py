"""PostgreSQL row-level security (migration c3f9a7d2e5b8), tested in SQL.

The fixture data is created as the table owner (RLS bypassed); each test then
switches to the application role `vapt360_app` inside a SAVEPOINT (`SET LOCAL
ROLE` is undone when the savepoint rolls back) and checks what that role can
see and change for a given organisation context.
"""
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.models.enums import UserRole
from tests.test_multitenancy import MARK, tenant_b  # noqa: F401  (fixture)


class AsRole:
    def __init__(self, db, role="vapt360_app", org=None, scope="tenant"):
        self.db, self.role, self.org, self.scope = db, role, org, scope

    def __enter__(self):
        self.sp = self.db.begin_nested()
        self.db.execute(text(f"SET LOCAL ROLE {self.role}"))
        self.db.execute(text("SELECT set_config('app.org_id', :o, true), set_config('app.scope', :s, true)"),
                        {"o": str(self.org) if self.org else "", "s": self.scope})
        return self

    def scalar(self, sql, **params):
        return self.db.execute(text(sql), params).scalar()

    def __exit__(self, *exc):
        self.sp.rollback()
        return False


TENANT_TABLES = ("clients", "projects", "assets", "authorizations", "scope_entries", "scan_jobs", "findings",
                 "finding_occurrences", "finding_status_changes", "finding_comments", "project_members", "audit_events")


def _count(db, table, where="true", **p):
    return db.execute(text(f"SELECT count(*) FROM {table} WHERE {where}"), p).scalar()


def test_app_role_sees_only_its_own_organisation(db, tenant_b, project_a, admin):
    org_a, org_b = admin.organization_id, tenant_b["org"].id
    owner_b_findings = _count(db, "findings", "project_id = :p", p=tenant_b["project"].id)
    assert owner_b_findings == 1
    with AsRole(db, org=org_b) as r:
        assert r.scalar("SELECT count(*) FROM projects") == 1
        assert r.scalar("SELECT count(*) FROM findings") == owner_b_findings
        assert r.scalar("SELECT count(*) FROM projects WHERE id = :p", p=project_a.id) == 0
        assert r.scalar("SELECT count(*) FROM finding_comments WHERE body LIKE :m", m=f"{MARK}%") == 1
    with AsRole(db, org=org_a) as r:
        for table in TENANT_TABLES:
            leaked = r.scalar(f"SELECT count(*) FROM {table} t WHERE " + {
                "clients": "t.organization_id = :b", "projects": "t.organization_id = :b",
                "audit_events": "t.organization_id = :b",
                "finding_occurrences": "t.finding_id = :f", "finding_status_changes": "t.finding_id = :f",
                "finding_comments": "t.finding_id = :f",
            }.get(table, "t.project_id = :pb"), b=org_b, f=tenant_b["finding"].id, pb=tenant_b["project"].id)
            assert leaked == 0, table
        assert r.scalar("SELECT count(*) FROM users WHERE organization_id = :b", b=org_b) == 0


def test_no_context_sees_nothing(db, tenant_b, project_a):
    with AsRole(db, org=None, scope="none") as r:
        for table in TENANT_TABLES + ("users", "organizations"):
            assert r.scalar(f"SELECT count(*) FROM {table}") == 0, table


def test_auth_scope_reads_users_but_no_assessment_data(db, tenant_b):
    with AsRole(db, org=None, scope="auth") as r:
        assert r.scalar("SELECT count(*) FROM users") >= 3
        for table in TENANT_TABLES:
            if table != "audit_events":
                assert r.scalar(f"SELECT count(*) FROM {table}") == 0, table


def test_platform_scope_reads_orgs_and_users_but_no_assessment_data(db, tenant_b):
    with AsRole(db, org=None, scope="platform") as r:
        assert r.scalar("SELECT count(*) FROM organizations") >= 2
        for table in ("clients", "projects", "findings", "assets", "scan_jobs", "finding_comments"):
            assert r.scalar(f"SELECT count(*) FROM {table}") == 0, table
        # aggregate counts only, through the SECURITY DEFINER function
        assert r.scalar("SELECT projects FROM platform_org_stats() WHERE organization_id = :b", b=tenant_b["org"].id) == 1


def test_app_role_cannot_write_into_another_organisation(db, tenant_b, admin):
    with AsRole(db, org=admin.organization_id) as r, pytest.raises(DBAPIError) as exc:
        r.db.execute(text("INSERT INTO assets (id, project_id, name, asset_type, target, is_in_scope, attributes) "
                          "VALUES (:i, :p, 'x', 'domain', 'evil.example.com', false, '{}')"),
                     {"i": uuid.uuid4(), "p": tenant_b["project"].id})
    assert "row-level security" in str(exc.value).lower()
    with AsRole(db, org=admin.organization_id) as r:
        n = r.db.execute(text("UPDATE findings SET title = 'pwned' WHERE project_id = :p"), {"p": tenant_b["project"].id}).rowcount
        assert n == 0
        n = r.db.execute(text("DELETE FROM projects WHERE id = :p"), {"p": tenant_b["project"].id}).rowcount
        assert n == 0


def test_app_and_worker_roles_cannot_modify_audit_events(db, tenant_b):
    org_b = tenant_b["org"].id
    for role in ("vapt360_app", "vapt360_worker"):
        with AsRole(db, role=role, org=org_b) as r, pytest.raises(DBAPIError) as exc:
            r.db.execute(text("UPDATE audit_events SET detail = 'x'"))
        assert "permission denied" in str(exc.value).lower()
        with AsRole(db, role=role, org=org_b) as r, pytest.raises(DBAPIError):
            r.db.execute(text("DELETE FROM audit_events"))


def test_audit_trigger_blocks_even_the_owner_without_maintenance(db, tenant_b):
    sp = db.begin_nested()
    with pytest.raises(DBAPIError) as exc:
        db.execute(text("UPDATE audit_events SET detail = 'tampered' WHERE project_id = :p"), {"p": tenant_b["project"].id})
    assert "append-only" in str(exc.value)
    sp.rollback()
    sp = db.begin_nested()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM audit_events WHERE project_id = :p"), {"p": tenant_b["project"].id})
    sp.rollback()


# --- Worker under RLS (migration f9b2d6e4a8c3, Approval 2) -------------------
AUDIT_INSERT = ("INSERT INTO audit_events (event_type, actor_type, outcome, detail, organization_id) "
                "VALUES ('worker.rls_test', 'worker', 'success', 'rls test', :org)")


def test_worker_queue_scope_sees_jobs_of_every_organisation_and_nothing_else(db, tenant_b, project_a, admin):
    job_b = tenant_b["job"]
    with AsRole(db, role="vapt360_worker", scope="worker") as r:
        assert r.scalar("SELECT count(*) FROM scan_jobs WHERE id = :j", j=job_b.id) == 1
        assert r.scalar("SELECT count(*) FROM scan_jobs") == _count(db, "scan_jobs")
        # Tables the worker may read: tenant rows stay invisible in the queue scope (RLS).
        for table in ("projects", "assets", "authorizations", "findings", "mobile_artifacts", "audit_events"):
            assert r.scalar(f"SELECT count(*) FROM {table}") == 0, table
        # Tables the worker never needs: no privilege at all (Task 8, migration f1b3d5e7a9c2).
        for table in ("clients", "finding_comments", "users", "organizations", "reports"):
            sp = db.begin_nested()
            with pytest.raises(DBAPIError, match="permission denied"):
                db.execute(text(f"SELECT count(*) FROM {table}"))
            sp.rollback()
        # claim/renew: UPDATE scan_jobs is allowed in the queue scope
        assert db.execute(text("UPDATE scan_jobs SET heartbeat_at = now() WHERE id = :j"), {"j": job_b.id}).rowcount == 1
        # the organisation of a job is available as one UUID, not as rows
        assert r.scalar("SELECT scan_job_organization(:j)", j=job_b.id) == tenant_b["org"].id
        # platform audit events (no organisation) may be written
        db.execute(text(AUDIT_INSERT), {"org": None})


def test_worker_queue_scope_cannot_write_tenant_data_or_tenant_audit(db, tenant_b):
    with AsRole(db, role="vapt360_worker", scope="worker"):
        with pytest.raises(DBAPIError):
            db.execute(text(AUDIT_INSERT), {"org": tenant_b["org"].id})
    with AsRole(db, role="vapt360_worker", scope="worker"):              # tenant rows are invisible: nothing updated
        assert db.execute(text("UPDATE findings SET title = 'x' WHERE id = :f"), {"f": tenant_b["finding"].id}).rowcount == 0


def test_worker_job_scope_is_limited_to_the_job_organisation(db, tenant_b, project_a, admin):
    org_a, org_b = admin.organization_id, tenant_b["org"].id
    with AsRole(db, role="vapt360_worker", org=org_b, scope="tenant") as r:
        assert r.scalar("SELECT count(*) FROM findings WHERE id = :f", f=tenant_b["finding"].id) == 1
        assert r.scalar("SELECT count(*) FROM projects WHERE id = :p", p=project_a.id) == 0
        sp = db.begin_nested()                                          # users: no privilege at all (Task 8)
        with pytest.raises(DBAPIError, match="permission denied"):
            db.execute(text("SELECT count(*) FROM users WHERE organization_id = :a"), {"a": org_a})
        sp.rollback()
        db.execute(text(AUDIT_INSERT), {"org": org_b})                 # its own organisation: allowed
    with AsRole(db, role="vapt360_worker", org=org_b, scope="tenant"):
        with pytest.raises(DBAPIError):
            db.execute(text(AUDIT_INSERT), {"org": org_a})              # another organisation: refused


def test_worker_without_context_and_app_with_worker_scope_see_no_jobs(db, tenant_b):
    with AsRole(db, role="vapt360_worker", scope="none") as r:
        assert r.scalar("SELECT count(*) FROM scan_jobs") == 0
    with AsRole(db, role="vapt360_app", scope="worker") as r:           # the queue scope is worker-role only
        assert r.scalar("SELECT count(*) FROM scan_jobs") == 0
        assert r.scalar("SELECT count(*) FROM projects") == 0


def test_worker_role_cannot_read_platform_statistics(db):
    with AsRole(db, role="vapt360_worker", scope="worker"):
        with pytest.raises(DBAPIError):
            db.execute(text("SELECT * FROM platform_org_stats()")).all()


def test_rls_is_enabled_on_every_tenant_table(db):
    enabled = set(db.execute(text("SELECT relname FROM pg_class WHERE relrowsecurity AND relnamespace = 'public'::regnamespace")).scalars())
    assert set(TENANT_TABLES) | {"organizations", "users", "scope_approvals", "api_specifications", "mobile_artifacts",
                                 "invitations", "refresh_tokens", "password_reset_tokens", "revoked_access_tokens"} <= enabled
    roles = dict(db.execute(text("SELECT rolname, rolbypassrls FROM pg_roles WHERE rolname IN ('vapt360_app', 'vapt360_worker')")).all())
    assert roles == {"vapt360_app": False, "vapt360_worker": False}        # neither role bypasses RLS


def test_session_hook_applies_role_and_context_each_transaction(db, monkeypatch, admin):
    """app/db/rls.py: SET LOCAL ROLE + context at the start of every transaction."""
    from app.core.config import get_settings
    from app.db import rls
    from app.db.session import SessionLocal
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    s = SessionLocal()
    try:
        rls.set_context(s, organization_id=admin.organization_id, scope="tenant")
        assert s.execute(text("SELECT current_user")).scalar() == "vapt360_app"
        assert s.execute(text("SELECT current_setting('app.org_id', true)")).scalar() == str(admin.organization_id)
        s.commit()                                  # a service committing mid-request ...
        assert s.execute(text("SELECT current_user")).scalar() == "vapt360_app"          # ... keeps the role
        assert s.execute(text("SELECT current_setting('app.scope', true)")).scalar() == "tenant"
    finally:
        s.rollback()
        s.close()


def test_operator_cli_never_assumes_the_api_rls_role(monkeypatch):
    """Approval 2: backend/.env sets DB_SESSION_ROLE for the API; operator
    commands (bootstrap, retention) must still connect as the owner."""
    from app import cli
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert get_settings().db_session_role is None


def test_identity_scopes_may_insert_but_not_read_organisation_audit(db, tenant_b):
    """Migration a3e5c7b9d2f6: invitation accept / password reset ('auth') and
    super admin actions ('platform') write organisation audit events; reading
    stays tenant-only and tenant scope still cannot write for another org."""
    org_b = tenant_b["org"].id
    for scope in ("auth", "platform"):
        with AsRole(db, scope=scope) as r:
            db.execute(text(AUDIT_INSERT), {"org": org_b})
            assert r.scalar("SELECT count(*) FROM audit_events WHERE organization_id = :b", b=org_b) == 0
    with AsRole(db, role="vapt360_worker", scope="auth"):              # app role only
        with pytest.raises(DBAPIError):
            db.execute(text(AUDIT_INSERT), {"org": org_b})


def test_org_admin_scope_updates_only_its_own_organisation_row(db, tenant_b, admin):
    """Migration b8d1f3a5c7e9: PATCH /organization works under RLS for the
    caller's own organisation and never for another one."""
    org_a, org_b = admin.organization_id, tenant_b["org"].id
    with AsRole(db, org=org_b, scope="tenant"):
        assert db.execute(text("UPDATE organizations SET contact_email = 'b@example.org' WHERE id = :b"), {"b": org_b}).rowcount == 1
        assert db.execute(text("UPDATE organizations SET contact_email = 'x@example.org' WHERE id = :a"), {"a": org_a}).rowcount == 0


@pytest.mark.parametrize("loader", ["openapi", "apk"])
def test_worker_side_loaders_read_in_the_current_job_organisation(monkeypatch, loader):
    """Loaders that open their own session (OpenAPI document, APK bytes) must
    carry the job's tenant context; the OpenAPI loader lacked it and failed
    under vapt360_worker in the post-recovery live run."""
    from app.db import rls
    from app.db import session as session_mod
    seen = {}

    class FakeSession:
        info: dict

        def __init__(self):
            self.info = {}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            seen["ctx"] = dict(self.info.get("rls", {}))
            return False

        def get(self, *a, **k):
            return None

        def scalar(self, *a, **k):
            return None

    monkeypatch.setattr(session_mod, "SessionLocal", FakeSession)
    org = uuid.uuid4()
    token = rls.set_job_org(org)
    try:
        if loader == "openapi":
            from app.scanners.api import openapi_checks
            monkeypatch.setattr("app.services.openapi_service.current_specification", lambda db, asset_id: None)
            assert openapi_checks.load_current_document(uuid.uuid4()) is None
        else:
            from app.services.mobile_artifact_service import load_artifact_bytes
            assert load_artifact_bytes(uuid.uuid4()) is None
    finally:
        rls.reset_job_org(token)
    assert seen["ctx"] == {"org": str(org), "scope": "tenant"}
