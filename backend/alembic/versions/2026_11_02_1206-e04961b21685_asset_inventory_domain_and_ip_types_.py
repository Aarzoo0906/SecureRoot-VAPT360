"""asset inventory: domain and ip types, attributes, scope default

Revision ID: e04961b21685
Revises: 3f176cf8df50
Create Date: 2026-11-02 12:06:00

Hand-written: Alembic autogenerate does not detect CHECK constraint changes.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "e04961b21685"
down_revision: Union[str, Sequence[str], None] = "3f176cf8df50"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

OLD_TYPES = (
    "web_application", "api", "mobile_application", "network_range",
    "host", "cloud_account", "kubernetes_cluster", "other",
)
NEW_TYPES = ("domain", "ip_address") + OLD_TYPES


def _check_sql(values: tuple[str, ...]) -> str:
    quoted = ", ".join(f"'{v}'" for v in values)
    return f"asset_type IN ({quoted})"


def upgrade() -> None:
    # 1. Widen the asset_type vocabulary.
    op.drop_constraint(op.f("ck_assets_asset_type"), "assets", type_="check")
    op.create_check_constraint(op.f("ck_assets_asset_type"), "assets", _check_sql(NEW_TYPES))

    # 2. Per-type metadata.
    op.add_column(
        "assets",
        sa.Column(
            "attributes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )

    # 3. Registration never implies scope approval.
    op.alter_column("assets", "is_in_scope", server_default=sa.text("false"))


def downgrade() -> None:
    op.alter_column("assets", "is_in_scope", server_default=sa.text("true"))
    op.drop_column("assets", "attributes")
    # Rows using the new types would violate the old constraint; none exist
    # before this revision, so no data migration is attempted.
    op.drop_constraint(op.f("ck_assets_asset_type"), "assets", type_="check")
    op.create_check_constraint(op.f("ck_assets_asset_type"), "assets", _check_sql(OLD_TYPES))
