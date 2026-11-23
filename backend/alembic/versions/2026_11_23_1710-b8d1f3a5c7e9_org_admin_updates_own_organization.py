"""organisation admins may update their own organisation row (Approval 2 live RLS run)

Revision ID: b8d1f3a5c7e9
Revises: a3e5c7b9d2f6
Create Date: 2026-11-23 17:10:00

PATCH /organization (Organisation Admin edits the profile: name, contact
email, branding) failed under enforced RLS because organizations'
tenant_isolation WITH CHECK allowed writes only in the 'platform' scope.
The check now also allows the caller's own organisation in the 'tenant'
scope. Visibility (USING) is unchanged. Status changes stay platform-only in
the API (require_admin + an explicit 403 for `status`).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'b8d1f3a5c7e9'
down_revision: Union[str, Sequence[str], None] = 'a3e5c7b9d2f6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

USING = "id = app_current_org() OR app_current_scope() IN ('platform', 'auth')"
OLD_CHECK = "app_current_scope() = 'platform'"
NEW_CHECK = "app_current_scope() = 'platform' OR (app_current_scope() = 'tenant' AND id = app_current_org())"


def _replace(check: str) -> None:
    bind = op.get_bind()
    bind.execute(sa.text("DROP POLICY tenant_isolation ON organizations"))
    bind.execute(sa.text(f"CREATE POLICY tenant_isolation ON organizations USING ({USING}) WITH CHECK ({check})"))


def upgrade() -> None:
    _replace(NEW_CHECK)


def downgrade() -> None:
    _replace(OLD_CHECK)
