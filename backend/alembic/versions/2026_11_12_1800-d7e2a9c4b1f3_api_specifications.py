"""api specifications: imported OpenAPI documents, append-only versions

Revision ID: d7e2a9c4b1f3
Revises: c41f7b92d5e8
Create Date: 2026-11-12 18:00:00.000000

Adds one table, `api_specifications` (Day 23). Each row is one imported
version of an `api` asset's OpenAPI document: the canonical redacted JSON
text, its hash, validation summary, declared servers and the extracted
endpoint inventory. Rows are append-only; replacement marks the previous
version `superseded_at`, archival sets `archived_at`. A partial unique index
guarantees at most one current version per asset.

Written by hand, no data migration: the table starts empty. Downgrade drops
the table and therefore every imported specification (documentation data
only; no finding, scope or job references point at it).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'd7e2a9c4b1f3'
down_revision: Union[str, Sequence[str], None] = 'c41f7b92d5e8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'api_specifications',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('asset_id', sa.UUID(), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('source_format', sa.String(length=10), nullable=False),
        sa.Column('spec_version', sa.String(length=20), nullable=False),
        sa.Column('title', sa.String(length=300), nullable=True),
        sa.Column('label', sa.String(length=100), nullable=True),
        sa.Column('content', sa.Text(), nullable=False),
        sa.Column('content_sha256', sa.String(length=64), nullable=False),
        sa.Column('submitted_sha256', sa.String(length=64), nullable=False),
        sa.Column('size_bytes', sa.Integer(), nullable=False),
        sa.Column('validation_status', sa.String(length=20), nullable=False),
        sa.Column('validation_summary', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column('servers', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column('inventory', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column('path_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('operation_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('redaction_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('created_by_id', sa.UUID(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('superseded_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('archived_by_id', sa.UUID(), nullable=True),
        sa.Column('archive_reason', sa.String(length=200), nullable=True),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], name=op.f('fk_api_specifications_asset_id_assets'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_api_specifications_project_id_projects'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], name=op.f('fk_api_specifications_created_by_id_users'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['archived_by_id'], ['users.id'], name=op.f('fk_api_specifications_archived_by_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_api_specifications')),
        sa.UniqueConstraint('asset_id', 'version', name='uq_api_specifications_asset_id_version'),
    )
    op.create_index(op.f('ix_api_specifications_asset_id'), 'api_specifications', ['asset_id'], unique=False)
    op.create_index(op.f('ix_api_specifications_project_id'), 'api_specifications', ['project_id'], unique=False)
    # At most one current (not superseded, not archived) version per asset.
    op.create_index(
        'ix_api_specifications_current', 'api_specifications', ['asset_id'], unique=True,
        postgresql_where=sa.text('superseded_at IS NULL AND archived_at IS NULL'),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('ix_api_specifications_current', table_name='api_specifications')
    op.drop_index(op.f('ix_api_specifications_project_id'), table_name='api_specifications')
    op.drop_index(op.f('ix_api_specifications_asset_id'), table_name='api_specifications')
    op.drop_table('api_specifications')
