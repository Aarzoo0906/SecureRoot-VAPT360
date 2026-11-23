"""PostgreSQL row-level security for tenant isolation (defence in depth)

Revision ID: c3f9a7d2e5b8
Revises: b6e2f8a4c1d7
Create Date: 2026-11-23 13:00:00.000000

The application layer (app/services/access_service.py) is the primary
control. This revision adds a second, independent barrier in the database.

Roles (cluster-wide, created only if absent, NOLOGIN):
* vapt360_app    - API sessions. Subject to RLS (not the table owner, not a
                   superuser, no BYPASSRLS). The API switches to it with
                   `SET LOCAL ROLE` at the start of every transaction when
                   DB_SESSION_ROLE=vapt360_app (app/db/rls.py).
* vapt360_worker - the scan worker: claims jobs of every organisation by
                   design, so it has BYPASSRLS. It is authorised per job by
                   the recorded authorization + scope approval instead.
Neither role may UPDATE, DELETE or TRUNCATE audit_events (privilege level, in
addition to the append-only trigger of b6e2f8a4c1d7).

Per-transaction context (always SET LOCAL / set_config(..., true)):
* app.org_id - the caller's organisation (UUID text) or empty.
* app.scope  - 'tenant' (signed-in organisation user), 'platform' (super
               admin: organisations/users only), 'auth' (sign-in and token
               resolution: may read users/organisations, nothing else).

Policies: organisation-owned tables compare organization_id; project-owned
tables require their project (or parent finding/authorization) to be in the
current organisation. scan_profiles, worker_instances and alembic_version are
global catalogues and stay without RLS.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'c3f9a7d2e5b8'
down_revision: Union[str, Sequence[str], None] = 'b6e2f8a4c1d7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLES = ("vapt360_app", "vapt360_worker")

ORG = "app_current_org()"
IN_ORG_PROJECT = f"project_id IN (SELECT p.id FROM projects p WHERE p.organization_id = {ORG})"
IN_ORG_FINDING = (f"finding_id IN (SELECT f.id FROM findings f JOIN projects p ON p.id = f.project_id "
                  f"WHERE p.organization_id = {ORG})")
IN_ORG_AUTHZ = (f"authorization_id IN (SELECT a.id FROM authorizations a JOIN projects p ON p.id = a.project_id "
                f"WHERE p.organization_id = {ORG})")

# table -> (USING expression, WITH CHECK expression)
POLICIES = {
    "organizations": (f"id = {ORG} OR app_current_scope() IN ('platform', 'auth')",
                      "app_current_scope() = 'platform'"),
    "users": (f"organization_id = {ORG} OR app_current_scope() IN ('platform', 'auth')",
              f"organization_id = {ORG} OR app_current_scope() IN ('platform', 'auth')"),
    "clients": (f"organization_id = {ORG}", f"organization_id = {ORG}"),
    "projects": (f"organization_id = {ORG}", f"organization_id = {ORG}"),
    "audit_events": (f"organization_id = {ORG} OR (organization_id IS NULL AND app_current_scope() = 'platform')",
                     f"organization_id = {ORG} OR (organization_id IS NULL AND app_current_scope() IN ('platform', 'auth'))"),
    "project_members": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "assets": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "authorizations": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "scope_entries": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "scope_approvals": (IN_ORG_AUTHZ, IN_ORG_AUTHZ),
    "api_specifications": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "mobile_artifacts": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "scan_jobs": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "findings": (IN_ORG_PROJECT, IN_ORG_PROJECT),
    "finding_occurrences": (IN_ORG_FINDING, IN_ORG_FINDING),
    "finding_status_changes": (IN_ORG_FINDING, IN_ORG_FINDING),
    "finding_comments": (IN_ORG_FINDING, IN_ORG_FINDING),
}


PLATFORM_STATS = """
CREATE OR REPLACE FUNCTION platform_org_stats()
RETURNS TABLE (organization_id uuid, users bigint, active_users bigint, clients bigint,
               projects bigint, scan_jobs bigint, open_findings bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT o.id,
         (SELECT count(*) FROM users u WHERE u.organization_id = o.id),
         (SELECT count(*) FROM users u WHERE u.organization_id = o.id AND u.is_active),
         (SELECT count(*) FROM clients c WHERE c.organization_id = o.id),
         (SELECT count(*) FROM projects p WHERE p.organization_id = o.id),
         (SELECT count(*) FROM scan_jobs j JOIN projects p ON p.id = j.project_id WHERE p.organization_id = o.id),
         (SELECT count(*) FROM findings f JOIN projects p ON p.id = f.project_id
           WHERE p.organization_id = o.id AND f.status IN ('open', 'confirmed', 'in_progress'))
  FROM organizations o
$$;
REVOKE ALL ON FUNCTION platform_org_stats() FROM PUBLIC;
"""


def upgrade() -> None:
    bind = op.get_bind()
    for role in ROLES:
        bypass = "BYPASSRLS" if role == "vapt360_worker" else "NOBYPASSRLS"
        bind.execute(sa.text(
            f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
            f"CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE {bypass}; END IF; END $$"
        ))
        bind.execute(sa.text(f"GRANT USAGE ON SCHEMA public TO {role}"))
        bind.execute(sa.text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}"))
        bind.execute(sa.text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}"))
        bind.execute(sa.text(
            f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role}"
        ))
        bind.execute(sa.text(f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM {role}"))
        bind.execute(sa.text(f"REVOKE ALL ON alembic_version FROM {role}"))
        bind.execute(sa.text(f"GRANT SELECT ON alembic_version TO {role}"))

    bind.execute(sa.text(
        "CREATE OR REPLACE FUNCTION app_current_org() RETURNS uuid LANGUAGE sql STABLE AS "
        "$$ SELECT NULLIF(current_setting('app.org_id', true), '')::uuid $$"
    ))
    bind.execute(sa.text(
        "CREATE OR REPLACE FUNCTION app_current_scope() RETURNS text LANGUAGE sql STABLE AS "
        "$$ SELECT COALESCE(NULLIF(current_setting('app.scope', true), ''), 'none') $$"
    ))

    for table, (using, check) in POLICIES.items():
        bind.execute(sa.text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
        bind.execute(sa.text(f"CREATE POLICY tenant_isolation ON {table} USING ({using}) WITH CHECK ({check})"))

    # Platform statistics for the super admin: COUNTS ONLY, never rows. Owned
    # by the migration (table owner) so it can count across organisations;
    # search_path pinned (SECURITY DEFINER hygiene).
    bind.execute(sa.text(PLATFORM_STATS))
    for role in ROLES:
        bind.execute(sa.text(f"GRANT EXECUTE ON FUNCTION platform_org_stats() TO {role}"))


def downgrade() -> None:
    bind = op.get_bind()
    for table in POLICIES:
        bind.execute(sa.text(f"DROP POLICY IF EXISTS tenant_isolation ON {table}"))
        bind.execute(sa.text(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"))
    bind.execute(sa.text("DROP FUNCTION IF EXISTS platform_org_stats()"))
    bind.execute(sa.text("DROP FUNCTION IF EXISTS app_current_scope()"))
    bind.execute(sa.text("DROP FUNCTION IF EXISTS app_current_org()"))
    for role in ROLES:
        bind.execute(sa.text(
            f"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM {role}"
        ))
        bind.execute(sa.text(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}"))
        bind.execute(sa.text(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {role}"))
        bind.execute(sa.text(f"REVOKE USAGE ON SCHEMA public FROM {role}"))
    # The roles are cluster-wide and may be used by another database of the
    # same cluster (e.g. the test database); they are intentionally not dropped.
