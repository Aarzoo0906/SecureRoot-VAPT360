"""platform_user_projects(): strict platform scope and minimum platform visibility

Revision ID: d5f7a9c1e3b2
Revises: c2e4a6b8d0f1
Create Date: 2026-11-25 11:00:00

Security review of c2e4a6b8d0f1 (2026-11-25), owner decisions:

A. Strict scope. The function answers ONLY when app_current_scope() =
   'platform' AND app_current_org() IS NULL. An unset or empty app.scope
   resolves to 'none' and is refused (c2e4a6b8d0f1 let an unset context
   through). The Super Admin route re-asserts its authentication-established
   platform context in the transaction (app.db.rls.apply_platform_scope), so
   the route works in owner mode too.

B. Minimum platform visibility (Option 2). Project name and code are tenant
   data and are no longer returned. Remaining columns: project id, project
   status, organisation id, membership role, origin, assigned date. Ordering
   no longer uses the project name.

The return type changes, so the function is dropped and recreated (one
transaction). The previous owner is captured and restored; EXECUTE is
revoked from PUBLIC and granted only to vapt360_app. SECURITY DEFINER,
STABLE and the pinned search_path are kept. The downgrade restores the exact
c2e4a6b8d0f1 definition, owner and grants.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'd5f7a9c1e3b2'
down_revision: Union[str, Sequence[str], None] = 'c2e4a6b8d0f1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SIGNATURE = "platform_user_projects(uuid)"

NEW_FUNCTION = """
CREATE FUNCTION platform_user_projects(target uuid)
RETURNS TABLE (project_id uuid, project_status text, organization_id uuid,
               project_role text, origin text, assigned_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT p.id, p.status::text, p.organization_id,
         m.role::text, m.origin::text, m.created_at
  FROM project_members m
  JOIN projects p ON p.id = m.project_id
  JOIN users u ON u.id = m.user_id
  WHERE m.user_id = target
    AND u.organization_id IS NOT NULL
    AND p.organization_id = u.organization_id
    -- Strict: only the platform context established for a super admin.
    -- Unset or empty app.scope resolves to 'none' and is refused.
    AND app_current_scope() = 'platform'
    AND app_current_org() IS NULL
  ORDER BY m.created_at, p.id
$$;
"""

# Exact definition of revision c2e4a6b8d0f1 (restored by the downgrade).
PREVIOUS_FUNCTION = """
CREATE FUNCTION platform_user_projects(target uuid)
RETURNS TABLE (project_id uuid, project_name text, project_code text, project_status text,
               organization_id uuid, project_role text, origin text, assigned_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT p.id, p.name::text, p.code::text, p.status::text, p.organization_id,
         m.role::text, m.origin::text, m.created_at
  FROM project_members m
  JOIN projects p ON p.id = m.project_id
  JOIN users u ON u.id = m.user_id
  WHERE m.user_id = target
    AND u.organization_id IS NOT NULL
    AND p.organization_id = u.organization_id
    -- Scope-bound whenever an RLS context is in use (enforced mode always sets
    -- one): only 'platform'. With no context at all (owner connection, RLS
    -- bypassed anyway) the caller is trusted application/test code.
    AND (app_current_scope() = 'platform' OR coalesce(current_setting('app.scope', true), '') = '')
  ORDER BY p.name, p.id
$$;
"""

GRANTS = f"""
REVOKE ALL ON FUNCTION {SIGNATURE} FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {SIGNATURE} TO vapt360_app;
"""


def _replace(definition: str) -> None:
    bind = op.get_bind()
    owner = bind.scalar(sa.text(
        "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "WHERE n.nspname = 'public' AND p.oid = to_regprocedure(:sig)"), {"sig": SIGNATURE})
    bind.execute(sa.text(f"DROP FUNCTION IF EXISTS {SIGNATURE}"))
    bind.execute(sa.text(definition))
    if owner:
        quoted = bind.dialect.identifier_preparer.quote(owner)
        bind.execute(sa.text(f"ALTER FUNCTION {SIGNATURE} OWNER TO {quoted}"))
    bind.execute(sa.text(GRANTS))


def upgrade() -> None:
    _replace(NEW_FUNCTION)


def downgrade() -> None:
    _replace(PREVIOUS_FUNCTION)
