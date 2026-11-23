"""finding comments: append-only analyst notes on findings

Revision ID: f4a1c9e7b2d6
Revises: e8f3b0d5c2a4
Create Date: 2026-11-13 09:00:00.000000

Adds one table, `finding_comments` (Day 24). Each row is one plain-text
analyst note on one finding: body (1-4000 characters, CHECK-enforced),
author, timestamp. Rows are append-only by application design (no update or
delete route exists). `finding_id` cascades with the finding; `author_id` is
set NULL if the user is removed so the note survives.

Written by hand, no data migration: the table starts empty. Downgrade drops
the table and every comment in it (notes only; nothing references it).
Approved for the isolated test database on 2026-11-13; the development
database is upgraded by the operator with `alembic upgrade head`.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'f4a1c9e7b2d6'
down_revision: Union[str, Sequence[str], None] = 'e8f3b0d5c2a4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'finding_comments',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('finding_id', sa.UUID(), nullable=False),
        sa.Column('author_id', sa.UUID(), nullable=True),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint('char_length(body) >= 1 AND char_length(body) <= 4000', name=op.f('ck_finding_comments_body_length')),
        sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], name=op.f('fk_finding_comments_finding_id_findings'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['author_id'], ['users.id'], name=op.f('fk_finding_comments_author_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_finding_comments')),
    )
    op.create_index(op.f('ix_finding_comments_finding_id'), 'finding_comments', ['finding_id'], unique=False)
    op.create_index(op.f('ix_finding_comments_author_id'), 'finding_comments', ['author_id'], unique=False)
    op.create_index(op.f('ix_finding_comments_created_at'), 'finding_comments', ['created_at'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_finding_comments_created_at'), table_name='finding_comments')
    op.drop_index(op.f('ix_finding_comments_author_id'), table_name='finding_comments')
    op.drop_index(op.f('ix_finding_comments_finding_id'), table_name='finding_comments')
    op.drop_table('finding_comments')
