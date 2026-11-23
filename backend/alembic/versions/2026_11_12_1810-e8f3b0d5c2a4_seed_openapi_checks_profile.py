"""seed scan profile for the offline openapi-checks adapter

Revision ID: e8f3b0d5c2a4
Revises: d7e2a9c4b1f3
Create Date: 2026-11-12 18:10:00.000000

Data-only migration (Day 23): one scan profile, `api-openapi-checks`, module
`api`, adapter `openapi-checks`, so an analyst can queue the offline
specification checks through the ordinary scan-job path. The profile config
is the adapter's closed schema default (`checks: baseline`, 5 minutes).
Kept separate from the table migration so it can be approved on its own.
Downgrade deletes the profile row (scan_jobs.profile_id is RESTRICT: if jobs
reference it, the downgrade fails rather than orphaning them).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'e8f3b0d5c2a4'
down_revision: Union[str, Sequence[str], None] = 'd7e2a9c4b1f3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

PROFILE_ID = '7b1d4a0e-0007-4f2a-9c1e-000000000007'
PROFILE = {
    'id': PROFILE_ID, 'key': 'api-openapi-checks',
    'name': 'API - OpenAPI specification checks (offline)',
    'description': 'Declarative checks over the imported OpenAPI document: plaintext servers, missing or weak security declarations, deprecated operations, redacted secrets. No network access.',
    'module': 'api', 'scanner_adapter': 'openapi-checks',
    'config': {'max_duration_minutes': 5, 'checks': 'baseline'},
    'is_enabled': True,
}


def upgrade() -> None:
    scan_profiles = sa.table(
        'scan_profiles',
        sa.column('id', sa.UUID()), sa.column('key', sa.String()), sa.column('name', sa.String()),
        sa.column('description', sa.Text()), sa.column('module', sa.String()), sa.column('scanner_adapter', sa.String()),
        sa.column('config', postgresql.JSONB()), sa.column('is_enabled', sa.Boolean()),
    )
    op.bulk_insert(scan_profiles, [PROFILE])


def downgrade() -> None:
    op.execute(sa.text("DELETE FROM scan_profiles WHERE id = CAST(:id AS uuid)").bindparams(id=PROFILE_ID))
