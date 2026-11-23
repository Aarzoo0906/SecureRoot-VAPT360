"""worker instances: background worker liveness registry

Revision ID: b5d2f8a1c3e7
Revises: a9c3e1f7d2b4
Create Date: 2026-11-16 15:00:00.000000

Adds one table, `worker_instances` (operational readiness milestone). One
row per worker identity: random per-process `instance_id` token, state
(starting / healthy / shutting_down / stopped / stale), start, last
heartbeat and stop timestamps, the job currently executing and a processed
count. No existing table is altered and no data is migrated: the table
starts empty and is filled by workers at startup.

Downgrade drops the table (liveness history only; nothing references it,
and `scan_jobs.worker_id` is a plain string that stays valid).

Not applied by the implementing change. Operator command, after approval:
    cd backend && venv\\Scripts\\python.exe -m alembic upgrade head
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'b5d2f8a1c3e7'
down_revision: Union[str, Sequence[str], None] = 'a9c3e1f7d2b4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'worker_instances',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('worker_id', sa.String(length=100), nullable=False),
        sa.Column('instance_id', sa.UUID(), nullable=False),
        sa.Column('state', sa.String(length=16), nullable=False),
        sa.Column('version', sa.String(length=40), nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('last_heartbeat_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('stopped_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('current_job_id', sa.UUID(), nullable=True),
        sa.Column('jobs_processed', sa.Integer(), server_default='0', nullable=False),
        sa.CheckConstraint(
            "state IN ('starting', 'healthy', 'shutting_down', 'stopped', 'stale')",
            name=op.f('ck_worker_instances_state_values'),
        ),
        sa.CheckConstraint('jobs_processed >= 0', name=op.f('ck_worker_instances_jobs_processed_non_negative')),
        sa.ForeignKeyConstraint(['current_job_id'], ['scan_jobs.id'],
                                name=op.f('fk_worker_instances_current_job_id_scan_jobs'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_worker_instances')),
        sa.UniqueConstraint('worker_id', name=op.f('uq_worker_instances_worker_id')),
    )
    op.create_index(op.f('ix_worker_instances_last_heartbeat_at'), 'worker_instances', ['last_heartbeat_at'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_worker_instances_last_heartbeat_at'), table_name='worker_instances')
    op.drop_table('worker_instances')
