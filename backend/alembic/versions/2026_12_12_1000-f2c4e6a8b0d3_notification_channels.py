"""outbound notifications: channels and deliveries

Revision ID: f2c4e6a8b0d3
Revises: e5a7c9b1d3f4
Create Date: 2026-12-12 10:00:00.000000

* notification_channels (organisation-level) and notification_deliveries, both under RLS (tenant_isolation),
  PUBLIC revoked.
* Privileges: vapt360_app gets SELECT/INSERT/UPDATE/DELETE on channels (admin routes) and SELECT on deliveries.
  Deliveries are written only by the operator's dispatcher command, which connects as the table owner.
  vapt360_worker gets nothing: the scan worker never sends notifications.
* No secret column exists: a channel stores only the NAME of an operator-mounted secret file.

Downgrade drops both tables (configuration and delivery history only; no assessment data).
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = 'f2c4e6a8b0d3'
down_revision: Union[str, Sequence[str], None] = 'e5a7c9b1d3f4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

APP = "vapt360_app"
WORKER = "vapt360_worker"
ORG = "app_current_scope() = 'tenant' AND organization_id = app_current_org()"


def _if_role(role: str, sql: str) -> str:
    return f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN {sql}; END IF; END $$"


def _secure(table: str, app_privs: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({ORG}) WITH CHECK ({ORG})")
    op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
    for role in (APP, WORKER):
        op.execute(_if_role(role, f"REVOKE ALL ON {table} FROM {role}"))
    op.execute(_if_role(APP, f"GRANT {app_privs} ON {table} TO {APP}"))


def upgrade() -> None:
    op.create_table(
        "notification_channels",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=True),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("secret_ref", sa.String(length=64), nullable=True),
        sa.Column("config", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("events", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("min_severity", sa.String(length=20), server_default="high", nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("active_since", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by_id", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("kind IN ('email', 'slack', 'teams', 'zoho_cliq', 'jira')", name=op.f("ck_notification_channels_kind_values")),
        sa.CheckConstraint("min_severity IN ('critical', 'high', 'medium', 'low', 'informational')",
                           name=op.f("ck_notification_channels_min_severity_values")),
        sa.CheckConstraint("(kind = 'email' AND secret_ref IS NULL) OR (kind <> 'email' AND secret_ref IS NOT NULL "
                           "AND secret_ref ~ '^[a-z0-9][a-z0-9_-]{0,63}$')", name=op.f("ck_notification_channels_secret_ref_shape")),
        sa.CheckConstraint("char_length(name) BETWEEN 1 AND 100", name=op.f("ck_notification_channels_name_length")),
        sa.CheckConstraint("jsonb_typeof(events) = 'array' AND jsonb_typeof(config) = 'object'",
                           name=op.f("ck_notification_channels_json_shapes")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"],
                                name=op.f("fk_notification_channels_organization_id_organizations"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], name=op.f("fk_notification_channels_project_id_projects"),
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], name=op.f("fk_notification_channels_created_by_id_users"),
                                ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_channels")),
        sa.UniqueConstraint("organization_id", "name", name="uq_notification_channels_org_name"),
    )
    op.create_index(op.f("ix_notification_channels_organization_id"), "notification_channels", ["organization_id"])

    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("channel_id", sa.UUID(), nullable=False),
        sa.Column("audit_event_id", sa.UUID(), nullable=False),
        sa.Column("event_key", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("error_code", sa.String(length=60), nullable=True),
        sa.Column("attempted_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("status IN ('sent', 'failed', 'skipped')", name=op.f("ck_notification_deliveries_status_values")),
        sa.CheckConstraint("error_code IS NULL OR error_code ~ '^[a-z0-9_]{1,60}$'",
                           name=op.f("ck_notification_deliveries_error_code_format")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"],
                                name=op.f("fk_notification_deliveries_organization_id_organizations"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["channel_id"], ["notification_channels.id"],
                                name=op.f("fk_notification_deliveries_channel_id_notification_channels"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_deliveries")),
        sa.UniqueConstraint("channel_id", "audit_event_id", name="uq_notification_deliveries_channel_event"),
    )
    op.create_index(op.f("ix_notification_deliveries_organization_id"), "notification_deliveries", ["organization_id"])
    op.create_index(op.f("ix_notification_deliveries_channel_id"), "notification_deliveries", ["channel_id"])

    _secure("notification_channels", "SELECT, INSERT, UPDATE, DELETE")
    _secure("notification_deliveries", "SELECT")


def downgrade() -> None:
    op.drop_table("notification_deliveries")
    op.drop_table("notification_channels")
