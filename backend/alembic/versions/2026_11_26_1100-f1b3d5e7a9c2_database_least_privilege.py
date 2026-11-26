"""database least privilege: worker grants, strict platform statistics, database ACL

Revision ID: f1b3d5e7a9c2
Revises: e6a8c0b2d4f7
Create Date: 2026-11-26 11:00:00

Task 8 (production database security), master sprint 2026-11-26. Grants and
one function only; no schema or data change.

1. vapt360_worker keeps ONLY what the worker code needs (read-only audit of
   app/workers, the scanners and the services they call): it had full DML on
   every table, including users, invitations and session tokens.
2. Future tables no longer grant DML to vapt360_worker by default; worker
   access must be granted explicitly by the migration that needs it.
3. platform_org_stats() answers only in the platform scope (scope 'platform'
   and no organisation), like platform_user_projects() since d5f7a9c1e3b2.
   The platform routes re-assert their context with rls.apply_platform_scope.
4. PUBLIC loses CONNECT and TEMPORARY on this database (the restricted roles
   are NOLOGIN; the owner login is unaffected).

The downgrade restores the exact previous privileges and function body.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'f1b3d5e7a9c2'
down_revision: Union[str, Sequence[str], None] = 'e6a8c0b2d4f7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

WORKER = "vapt360_worker"

# Minimum worker privileges, with the code path that needs each.
WORKER_GRANTS = {
    "scan_jobs": "SELECT, UPDATE",               # claim, lease, heartbeat, finish, cancel, stale recovery
    "projects": "SELECT, UPDATE",                # lock_project() takes FOR UPDATE; audit reads organization_id
    "assets": "SELECT",                          # target validation
    "authorizations": "SELECT",                  # scope re-validation before execution
    "scope_entries": "SELECT",
    "scope_approvals": "SELECT",
    "scan_profiles": "SELECT",
    "findings": "SELECT, INSERT, UPDATE",        # ingestion upsert
    "finding_occurrences": "SELECT, INSERT",
    "finding_status_changes": "SELECT, INSERT",  # history, system reopen
    "audit_events": "SELECT, INSERT",            # audit_service.record (append-only)
    "worker_instances": "SELECT, INSERT, UPDATE, DELETE",   # registry, heartbeat, stale take-over
    "api_specifications": "SELECT",              # OpenAPI loader
    "mobile_artifacts": "SELECT",                # APK loader
}

PLATFORM_STATS_BODY = """
  SELECT o.id,
         (SELECT count(*) FROM users u WHERE u.organization_id = o.id),
         (SELECT count(*) FROM users u WHERE u.organization_id = o.id AND u.is_active),
         (SELECT count(*) FROM clients c WHERE c.organization_id = o.id),
         (SELECT count(*) FROM projects p WHERE p.organization_id = o.id),
         (SELECT count(*) FROM scan_jobs j JOIN projects p ON p.id = j.project_id WHERE p.organization_id = o.id),
         (SELECT count(*) FROM findings f JOIN projects p ON p.id = f.project_id
           WHERE p.organization_id = o.id AND f.status IN ('open', 'confirmed', 'in_progress'))
  FROM organizations o
"""
STATS_HEAD = """
CREATE OR REPLACE FUNCTION platform_org_stats()
RETURNS TABLE (organization_id uuid, users bigint, active_users bigint, clients bigint,
               projects bigint, scan_jobs bigint, open_findings bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$"""
STRICT_STATS = STATS_HEAD + PLATFORM_STATS_BODY + """  WHERE app_current_scope() = 'platform' AND app_current_org() IS NULL
$$;
REVOKE ALL ON FUNCTION platform_org_stats() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_org_stats() TO vapt360_app;
"""
PREVIOUS_STATS = STATS_HEAD + PLATFORM_STATS_BODY + """$$;
REVOKE ALL ON FUNCTION platform_org_stats() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_org_stats() TO vapt360_app;
"""


def _if_worker(sql: str) -> str:
    return f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{WORKER}') THEN {sql}; END IF; END $$"


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text(_if_worker(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {WORKER}")))
    for table, privileges in WORKER_GRANTS.items():
        bind.execute(sa.text(_if_worker(f"GRANT {privileges} ON {table} TO {WORKER}")))
    bind.execute(sa.text(_if_worker(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM {WORKER}")))
    bind.execute(sa.text(STRICT_STATS))
    bind.execute(sa.text("DO $$ BEGIN EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', "
                         "current_database()); END $$"))


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("DO $$ BEGIN EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO PUBLIC', "
                         "current_database()); END $$"))
    bind.execute(sa.text(PREVIOUS_STATS))
    bind.execute(sa.text(_if_worker(
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {WORKER}")))
    # Previous state (c3f9a7d2e5b8 + e7a3b5c9d1f4 + e6a8c0b2d4f7): DML on every
    # table except: audit_events append-only, reports without DELETE,
    # alembic_version read-only, invitation_project_grants none.
    bind.execute(sa.text(_if_worker(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {WORKER}")))
    for sql in (f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM {WORKER}",
                f"REVOKE DELETE, TRUNCATE ON reports FROM {WORKER}",
                f"REVOKE ALL ON alembic_version FROM {WORKER}",
                f"GRANT SELECT ON alembic_version TO {WORKER}",
                f"REVOKE ALL ON invitation_project_grants FROM {WORKER}"):
        bind.execute(sa.text(_if_worker(sql)))
