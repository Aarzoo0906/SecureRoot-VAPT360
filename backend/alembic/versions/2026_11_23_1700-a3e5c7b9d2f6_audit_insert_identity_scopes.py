"""audit inserts from the auth and platform scopes (found by the Approval 2 live RLS run)

Revision ID: a3e5c7b9d2f6
Revises: f9b2d6e4a8c3
Create Date: 2026-11-23 17:00:00

With RLS enforced for the API (DB_SESSION_ROLE=vapt360_app), identity flows
that run before a tenant context exists ('auth': invitation accept, password
reset) or as the platform operator ('platform': a super admin inviting an
organisation's admin, updating an organisation) write audit events that
belong to an organisation. tenant_isolation's WITH CHECK only allowed
organisation-less rows in those scopes, so the INSERT was refused (HTTP 500).

This adds one INSERT-only policy for the application role. Reading is
unchanged (tenant_isolation USING), audit_events stays append-only
(UPDATE/DELETE/TRUNCATE revoked and blocked by triggers), and tenant scope
still writes only its own organisation.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'a3e5c7b9d2f6'
down_revision: Union[str, Sequence[str], None] = 'f9b2d6e4a8c3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.get_bind().execute(sa.text(
        "CREATE POLICY identity_scope_audit_insert ON audit_events FOR INSERT TO vapt360_app "
        "WITH CHECK (app_current_scope() IN ('auth', 'platform'))"
    ))


def downgrade() -> None:
    op.get_bind().execute(sa.text("DROP POLICY IF EXISTS identity_scope_audit_insert ON audit_events"))
