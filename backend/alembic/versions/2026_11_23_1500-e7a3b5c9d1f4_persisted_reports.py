"""persisted PDF reports (history, download by id, retention)

Revision ID: e7a3b5c9d1f4
Revises: d4c8e1f6a2b9
Create Date: 2026-11-23 15:00:00.000000

Additive. PDFs are stored in the database (bytea) so they inherit the tenant's
row-level security and backups and no filesystem path exists. Policy: the
report's project must be in the current organisation (same as findings).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = 'e7a3b5c9d1f4'
down_revision: Union[str, Sequence[str], None] = 'd4c8e1f6a2b9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

POLICY = "organization_id = app_current_org()"


def upgrade() -> None:
    op.create_table(
        'reports',
        sa.Column('organization_id', sa.UUID(), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('reference', sa.String(length=40), nullable=False),
        sa.Column('report_type', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('title', sa.String(length=300), nullable=False),
        sa.Column('filename', sa.String(length=200), nullable=False),
        sa.Column('generated_by_id', sa.UUID(), nullable=True),
        sa.Column('generated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('parameters', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('finding_count', sa.Integer(), nullable=False),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('content', sa.LargeBinary(), nullable=True),
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.CheckConstraint("report_type IN ('project', 'asset')", name=op.f('ck_reports_report_type')),
        sa.CheckConstraint("status IN ('completed', 'expired')", name=op.f('ck_reports_report_status')),
        sa.CheckConstraint("(status = 'completed') = (content IS NOT NULL)", name=op.f('ck_reports_content_matches_status')),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name=op.f('fk_reports_organization_id_organizations'), ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_reports_project_id_projects'), ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['generated_by_id'], ['users.id'], name=op.f('fk_reports_generated_by_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_reports')),
        sa.UniqueConstraint('reference', name=op.f('uq_reports_reference')),
    )
    op.create_index(op.f('ix_reports_organization_id'), 'reports', ['organization_id'])
    op.create_index(op.f('ix_reports_project_id'), 'reports', ['project_id'])
    op.create_index(op.f('ix_reports_generated_at'), 'reports', ['generated_at'])
    bind = op.get_bind()
    for role in ("vapt360_app", "vapt360_worker"):
        bind.execute(sa.text(
            f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
            f"GRANT SELECT, INSERT, UPDATE ON reports TO {role}; "
            f"REVOKE DELETE, TRUNCATE ON reports FROM {role}; END IF; END $$"))
    bind.execute(sa.text("ALTER TABLE reports ENABLE ROW LEVEL SECURITY"))
    bind.execute(sa.text(f"CREATE POLICY tenant_isolation ON reports USING ({POLICY}) WITH CHECK ({POLICY})"))


def downgrade() -> None:
    op.drop_table('reports')
