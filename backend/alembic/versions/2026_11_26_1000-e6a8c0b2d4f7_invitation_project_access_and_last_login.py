"""employee onboarding: invitation name and project access, last sign-in

Revision ID: e6a8c0b2d4f7
Revises: d5f7a9c1e3b2
Create Date: 2026-11-26 10:00:00

Master sprint, Phases 3-4 (2026-11-26). Forward-only, no data rewrite:

* invitations.full_name (nullable): the employee name entered by the inviter.
* invitation_project_grants: the projects (and project role) chosen when an
  employee is invited. Applied as project memberships ONLY when the
  invitation is accepted. Organisation-scoped and protected by row-level
  security (tenant scope of the same organisation only; no platform or auth
  access). The worker role gets no privileges on it.
* users.last_login_at (nullable): set on every successful password sign-in.
* project_members.origin also allows 'invitation' (memberships created by an
  accepted invitation).

Downgrade drops the new table and columns and restores the previous origin
CHECK; memberships created by invitations are kept and relabelled 'manual'
first (the only data change, needed for the old CHECK).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = 'e6a8c0b2d4f7'
down_revision: Union[str, Sequence[str], None] = 'd5f7a9c1e3b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

GRANTS_TABLE = "invitation_project_grants"
TENANT_ONLY = "organization_id = app_current_org() AND app_current_scope() = 'tenant'"


def upgrade() -> None:
    op.add_column("invitations", sa.Column("full_name", sa.String(length=150), nullable=True))
    op.add_column("users", sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        GRANTS_TABLE,
        sa.Column("invitation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.CheckConstraint("role IN ('analyst', 'viewer')", name=op.f("ck_invitation_project_grants_role_values")),
        sa.ForeignKeyConstraint(["invitation_id"], ["invitations.id"], ondelete="CASCADE",
                                name=op.f("fk_invitation_project_grants_invitation_id_invitations")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE",
                                name=op.f("fk_invitation_project_grants_organization_id_organizations")),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE",
                                name=op.f("fk_invitation_project_grants_project_id_projects")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_invitation_project_grants")),
        sa.UniqueConstraint("invitation_id", "project_id", name="uq_invitation_project_grants_invitation_project"),
    )
    for col in ("invitation_id", "organization_id", "project_id"):
        op.create_index(op.f(f"ix_invitation_project_grants_{col}"), GRANTS_TABLE, [col], unique=False)

    bind = op.get_bind()
    bind.execute(sa.text(f"ALTER TABLE {GRANTS_TABLE} ENABLE ROW LEVEL SECURITY"))
    bind.execute(sa.text(f"CREATE POLICY tenant_isolation ON {GRANTS_TABLE} USING ({TENANT_ONLY}) WITH CHECK ({TENANT_ONLY})"))
    # Default privileges (migration c3f9a7d2e5b8) give both app roles DML on new
    # tables; the worker never needs invitation data.
    bind.execute(sa.text(f"REVOKE ALL ON {GRANTS_TABLE} FROM PUBLIC"))
    bind.execute(sa.text(f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vapt360_worker') THEN "
                         f"REVOKE ALL ON {GRANTS_TABLE} FROM vapt360_worker; END IF; END $$"))
    bind.execute(sa.text(f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vapt360_app') THEN "
                         f"GRANT SELECT, INSERT, UPDATE, DELETE ON {GRANTS_TABLE} TO vapt360_app; END IF; END $$"))

    op.drop_constraint(op.f("ck_project_members_origin_values"), "project_members", type_="check")
    op.create_check_constraint(op.f("ck_project_members_origin_values"), "project_members",
                               "origin IN ('backfill', 'manual', 'invitation')")


def downgrade() -> None:
    op.execute("UPDATE project_members SET origin = 'manual' WHERE origin = 'invitation'")
    op.drop_constraint(op.f("ck_project_members_origin_values"), "project_members", type_="check")
    op.create_check_constraint(op.f("ck_project_members_origin_values"), "project_members",
                               "origin IN ('backfill', 'manual')")
    for col in ("project_id", "organization_id", "invitation_id"):
        op.drop_index(op.f(f"ix_invitation_project_grants_{col}"), table_name=GRANTS_TABLE)
    op.drop_table(GRANTS_TABLE)
    op.drop_column("users", "last_login_at")
    op.drop_column("invitations", "full_name")
