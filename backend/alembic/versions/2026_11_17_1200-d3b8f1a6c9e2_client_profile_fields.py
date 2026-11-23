"""client profile fields: website, phone, country, city, description, status

Revision ID: d3b8f1a6c9e2
Revises: c7e1a4b9d3f2
Create Date: 2026-11-17 12:00:00.000000

Adds five nullable columns and one NOT NULL status column with a server
default of 'active', so every existing client becomes Active without a data
rewrite. `status` is a VARCHAR(32) with a named CHECK (the project's
non-native enum convention, see app/models/enums.py).

Downgrade drops the six columns (and the status check and index). Applied to
the guarded test database by pytest; the development database needs explicit
approval and a backup.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'd3b8f1a6c9e2'
down_revision: Union[str, Sequence[str], None] = 'c7e1a4b9d3f2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('clients', sa.Column('website', sa.String(length=255), nullable=True))
    op.add_column('clients', sa.Column('phone', sa.String(length=32), nullable=True))
    op.add_column('clients', sa.Column('country', sa.String(length=100), nullable=True))
    op.add_column('clients', sa.Column('city', sa.String(length=100), nullable=True))
    op.add_column('clients', sa.Column('description', sa.Text(), nullable=True))
    op.add_column('clients', sa.Column(
        'status',
        sa.Enum('active', 'prospect', 'inactive', name='client_status', native_enum=False,
                create_constraint=True, length=32),
        server_default=sa.text("'active'"), nullable=False))
    op.create_index(op.f('ix_clients_status'), 'clients', ['status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_clients_status'), table_name='clients')
    op.drop_column('clients', 'status')   # its CHECK constraint goes with the column
    op.drop_column('clients', 'description')
    op.drop_column('clients', 'city')
    op.drop_column('clients', 'country')
    op.drop_column('clients', 'phone')
    op.drop_column('clients', 'website')
