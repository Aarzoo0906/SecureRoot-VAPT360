"""job outcome, running-job cancellation and session revocation

Revision ID: c7e1a4b9d3f2
Revises: b5d2f8a1c3e7
Create Date: 2026-11-17 09:00:00.000000

Final-sprint Day 1. Adds nullable columns only; no data is rewritten.

* users.password_changed_at: set by a password change. Access tokens carry
  the value they were issued under; a mismatch is rejected, so changing the
  password ends every other session immediately (not after 15 minutes).
* scan_jobs.outcome: what actually happened, alongside the lifecycle status:
  succeeded / partial (COMPLETED); timed_out, target_unreachable,
  scope_rejected, execution_failed, ... (FAILED); cancelled (CANCELLED).
  A zero-finding success and a failure can therefore never look alike.
  NULL for jobs that predate the column or are not finished.
* scan_jobs.cancel_requested_at / cancel_requested_by_id: a user asks to
  stop a RUNNING job; the worker's lease keeper sees it, stops the scanner
  process tree and finishes the job as CANCELLED.

Downgrade drops the four columns. Applied to the guarded test database by
pytest; the development database needs explicit approval and a backup.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'c7e1a4b9d3f2'
down_revision: Union[str, Sequence[str], None] = 'b5d2f8a1c3e7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

OUTCOMES = (
    "succeeded", "partial", "timed_out", "interrupted", "cancelled", "target_unreachable", "scope_rejected",
    "execution_failed", "adapter_unavailable", "invalid_configuration", "unsupported_target", "parsing_failed",
    "invalid_output", "unsupported_version", "lease_expired", "worker_restarted", "worker_error", "ingestion_failed",
)
OUTCOME_CHECK = "outcome IS NULL OR outcome IN (" + ", ".join(f"'{o}'" for o in OUTCOMES) + ")"


def upgrade() -> None:
    op.add_column('users', sa.Column('password_changed_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('scan_jobs', sa.Column('outcome', sa.String(length=32), nullable=True))
    op.add_column('scan_jobs', sa.Column('cancel_requested_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('scan_jobs', sa.Column('cancel_requested_by_id', sa.UUID(), nullable=True))
    op.create_foreign_key(op.f('fk_scan_jobs_cancel_requested_by_id_users'), 'scan_jobs', 'users',
                          ['cancel_requested_by_id'], ['id'], ondelete='SET NULL')
    op.create_check_constraint(op.f('ck_scan_jobs_outcome_values'), 'scan_jobs', OUTCOME_CHECK)


def downgrade() -> None:
    op.drop_constraint(op.f('ck_scan_jobs_outcome_values'), 'scan_jobs', type_='check')
    op.drop_constraint(op.f('fk_scan_jobs_cancel_requested_by_id_users'), 'scan_jobs', type_='foreignkey')
    op.drop_column('scan_jobs', 'cancel_requested_by_id')
    op.drop_column('scan_jobs', 'cancel_requested_at')
    op.drop_column('scan_jobs', 'outcome')
    op.drop_column('users', 'password_changed_at')
