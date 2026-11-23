"""mobile artifacts and scan_jobs.artifact_id (Day 2 mobile module)

Revision ID: f7a3c1e9b5d2
Revises: e5c9a2d7f4b1
Create Date: 2026-11-17 16:00:00.000000

* mobile_artifacts: validated APK uploads for mobile_application assets
  (bytes in a deferred bytea column, SHA-256 unique per asset, MD5 for MobSF).
* scan_jobs.artifact_id: the artifact a mobsf-static job analyses
  (nullable, ON DELETE SET NULL so job history survives artifact deletion).

Additive only; no existing row is rewritten. Downgrade drops the column and
the table (and therefore any uploaded binaries).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'f7a3c1e9b5d2'
down_revision: Union[str, Sequence[str], None] = 'e5c9a2d7f4b1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'mobile_artifacts',
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('asset_id', sa.UUID(), nullable=False),
        sa.Column('uploaded_by_id', sa.UUID(), nullable=True),
        sa.Column('file_name', sa.String(length=200), nullable=False),
        sa.Column('platform', sa.String(length=16), server_default='android', nullable=False),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('md5', sa.String(length=32), nullable=False),
        sa.Column('entry_count', sa.Integer(), nullable=False),
        sa.Column('uncompressed_bytes', sa.BigInteger(), nullable=False),
        sa.Column('content', sa.LargeBinary(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], name=op.f('fk_mobile_artifacts_asset_id_assets'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_mobile_artifacts_project_id_projects'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['uploaded_by_id'], ['users.id'], name=op.f('fk_mobile_artifacts_uploaded_by_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_mobile_artifacts')),
        sa.UniqueConstraint('asset_id', 'sha256', name='uq_mobile_artifacts_asset_id_sha256'),
    )
    op.create_index(op.f('ix_mobile_artifacts_asset_id'), 'mobile_artifacts', ['asset_id'], unique=False)
    op.create_index(op.f('ix_mobile_artifacts_project_id'), 'mobile_artifacts', ['project_id'], unique=False)
    op.add_column('scan_jobs', sa.Column('artifact_id', sa.UUID(), nullable=True))
    op.create_index(op.f('ix_scan_jobs_artifact_id'), 'scan_jobs', ['artifact_id'], unique=False)
    op.create_foreign_key(op.f('fk_scan_jobs_artifact_id_mobile_artifacts'), 'scan_jobs', 'mobile_artifacts',
                          ['artifact_id'], ['id'], ondelete='SET NULL')


def downgrade() -> None:
    op.drop_constraint(op.f('fk_scan_jobs_artifact_id_mobile_artifacts'), 'scan_jobs', type_='foreignkey')
    op.drop_index(op.f('ix_scan_jobs_artifact_id'), table_name='scan_jobs')
    op.drop_column('scan_jobs', 'artifact_id')
    op.drop_index(op.f('ix_mobile_artifacts_project_id'), table_name='mobile_artifacts')
    op.drop_index(op.f('ix_mobile_artifacts_asset_id'), table_name='mobile_artifacts')
    op.drop_table('mobile_artifacts')
