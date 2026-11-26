"""platform_user_projects(): a super admin's narrow view of one user's project memberships

Revision ID: c2e4a6b8d0f1
Revises: b8d1f3a5c7e9
Create Date: 2026-11-25 10:00:00

Task 5 (User-to-Project Overview). Under enforced RLS the super admin's
'platform' scope cannot read `projects` or `project_members` (organisation-
scoped policies, by design: no tenant data access). Like platform_org_stats()
(counts only), this SECURITY DEFINER function returns ONLY membership
metadata for ONE tenant user (project id, name, code, status, organisation,
membership role, origin, assigned date). No assessment data. It answers only
in the 'platform' scope (when an RLS context is set), only for vapt360_app, and only memberships inside the
user's own organisation. Adds a function; no schema or data change.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'c2e4a6b8d0f1'
down_revision: Union[str, Sequence[str], None] = 'b8d1f3a5c7e9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

FUNCTION = """
CREATE OR REPLACE FUNCTION platform_user_projects(target uuid)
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
REVOKE ALL ON FUNCTION platform_user_projects(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_user_projects(uuid) TO vapt360_app;
"""


def upgrade() -> None:
    op.get_bind().execute(sa.text(FUNCTION))


def downgrade() -> None:
    op.get_bind().execute(sa.text("DROP FUNCTION IF EXISTS platform_user_projects(uuid)"))
