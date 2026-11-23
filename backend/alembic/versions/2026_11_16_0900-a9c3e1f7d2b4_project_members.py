"""project members: project-level access isolation, with access-preserving backfill

Revision ID: a9c3e1f7d2b4
Revises: f4a1c9e7b2d6
Create Date: 2026-11-16 09:00:00.000000

Adds `project_members` (Day 28). A non-admin user reaches a project only
through a membership; global admins reach every project by policy and are
never members.

Backfill (preserves today's access exactly, grants nothing new): every
existing NON-ADMIN user (active or not) becomes a member of every existing
project with membership role = their current global role, origin 'backfill'.
Before this migration those users could already read every project, so no
privilege is added; administrators then prune with the membership API
(origin='backfill' marks the rows to review). Users and projects created
AFTER the migration get no automatic membership.

Downgrade drops the table. The application can also be returned to the old
global-role behaviour without a schema change by setting
PROJECT_ISOLATION_ENABLED=false.

NOT applied to the development database by the implementer; approved for the
isolated test database on 2026-11-16. Operator command (development DB):
    cd backend && python -m alembic upgrade head
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'a9c3e1f7d2b4'
down_revision: Union[str, Sequence[str], None] = 'f4a1c9e7b2d6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Every existing non-admin user x every existing project, role = global role.
# Kept as a constant so tests can verify exactly this statement. Idempotent
# (ON CONFLICT DO NOTHING) in case it is ever re-run.
BACKFILL_SQL = """
INSERT INTO project_members (id, project_id, user_id, role, origin, created_by_id, created_at, updated_at)
SELECT gen_random_uuid(), p.id, u.id, u.role, 'backfill', NULL, now(), now()
FROM projects AS p CROSS JOIN users AS u
WHERE u.role IN ('analyst', 'viewer')
ON CONFLICT (project_id, user_id) DO NOTHING
"""


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'project_members',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('role', sa.String(length=16), nullable=False),
        sa.Column('origin', sa.String(length=16), server_default='manual', nullable=False),
        sa.Column('created_by_id', sa.UUID(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint("role IN ('analyst', 'viewer')", name=op.f('ck_project_members_role_values')),
        sa.CheckConstraint("origin IN ('backfill', 'manual')", name=op.f('ck_project_members_origin_values')),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_project_members_project_id_projects'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_project_members_user_id_users'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], name=op.f('fk_project_members_created_by_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_project_members')),
        sa.UniqueConstraint('project_id', 'user_id', name='uq_project_members_project_id'),
    )
    op.create_index(op.f('ix_project_members_project_id'), 'project_members', ['project_id'], unique=False)
    op.create_index(op.f('ix_project_members_user_id'), 'project_members', ['user_id'], unique=False)

    # Access-preserving backfill (see module docstring).
    op.execute(BACKFILL_SQL)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_project_members_user_id'), table_name='project_members')
    op.drop_index(op.f('ix_project_members_project_id'), table_name='project_members')
    op.drop_table('project_members')
