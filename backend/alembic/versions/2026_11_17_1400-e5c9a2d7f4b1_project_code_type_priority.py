"""project code, type and priority

Revision ID: e5c9a2d7f4b1
Revises: d3b8f1a6c9e2
Create Date: 2026-11-17 14:00:00.000000

* projects.code: optional engagement reference (e.g. NEXA-VAPT-001), stored
  upper-case, unique across the platform (uq_projects_code). NULL for
  existing projects; NULLs never collide.
* projects.project_type: optional assessment type (web_application, api,
  network, mobile_application, cloud, infrastructure, other).
* projects.priority: NOT NULL, server default 'medium', so existing projects
  become Medium without a data rewrite.

Non-native enums (VARCHAR(32) + named CHECK), the project convention. Downgrade
drops the three columns with their constraints and indexes. Applied to the
guarded test database by pytest; the development database needs explicit
approval and a backup.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'e5c9a2d7f4b1'
down_revision: Union[str, Sequence[str], None] = 'd3b8f1a6c9e2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('projects', sa.Column('code', sa.String(length=50), nullable=True))
    op.add_column('projects', sa.Column(
        'project_type',
        sa.Enum('web_application', 'api', 'network', 'mobile_application', 'cloud', 'infrastructure', 'other',
                name='project_type', native_enum=False, create_constraint=True, length=32),
        nullable=True))
    op.add_column('projects', sa.Column(
        'priority',
        sa.Enum('low', 'medium', 'high', 'critical', name='project_priority', native_enum=False,
                create_constraint=True, length=32),
        server_default=sa.text("'medium'"), nullable=False))
    op.create_unique_constraint('uq_projects_code', 'projects', ['code'])
    op.create_index(op.f('ix_projects_project_type'), 'projects', ['project_type'], unique=False)
    op.create_index(op.f('ix_projects_priority'), 'projects', ['priority'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_projects_priority'), table_name='projects')
    op.drop_index(op.f('ix_projects_project_type'), table_name='projects')
    op.drop_constraint('uq_projects_code', 'projects', type_='unique')
    op.drop_column('projects', 'priority')       # CHECK constraints go with their columns
    op.drop_column('projects', 'project_type')
    op.drop_column('projects', 'code')
