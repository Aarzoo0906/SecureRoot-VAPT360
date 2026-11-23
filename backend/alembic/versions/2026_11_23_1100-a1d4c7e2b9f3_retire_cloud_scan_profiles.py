"""retire public/private cloud scan profiles (product scope: four categories)

Revision ID: a1d4c7e2b9f3
Revises: f7a3c1e9b5d2
Create Date: 2026-11-23 11:00:00.000000

The product now offers exactly four assessment categories (web, api, mobile,
network). The two seeded cloud profiles (`public-cloud-cis-l1` / prowler and
`private-cloud-cis` / kubescape) name adapters that are no longer registered.

* A profile with NO scan job is deleted.
* A profile that historical jobs still reference (scan_jobs.profile_id is
  ON DELETE RESTRICT) is kept, disabled, so that history stays readable. The
  application never lists profiles of retired modules either way.

CHECK constraints are intentionally NOT tightened: enum values public_cloud /
private_cloud / cloud_account / kubernetes_cluster / cloud stay valid so any
historical row in any environment keeps loading. Nothing else is touched.

Downgrade re-inserts the two seed rows exactly as revision 7de083dd1c5c
seeded them (only if they are absent).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'a1d4c7e2b9f3'
down_revision: Union[str, Sequence[str], None] = 'f7a3c1e9b5d2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CLOUD_KEYS = ("public-cloud-cis-l1", "private-cloud-cis")


def upgrade() -> None:
    bind = op.get_bind()
    params = {"keys": list(CLOUD_KEYS)}
    # Keep (disabled) any cloud profile that history references ...
    bind.execute(sa.text(
        "UPDATE scan_profiles SET is_enabled = false, updated_at = now() "
        "WHERE key = ANY(:keys) AND EXISTS (SELECT 1 FROM scan_jobs j WHERE j.profile_id = scan_profiles.id)"
    ), params)
    # ... and delete the rest.
    bind.execute(sa.text(
        "DELETE FROM scan_profiles "
        "WHERE key = ANY(:keys) AND NOT EXISTS (SELECT 1 FROM scan_jobs j WHERE j.profile_id = scan_profiles.id)"
    ), params)


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text(
        "INSERT INTO scan_profiles (id, key, name, description, module, scanner_adapter, config, is_enabled, created_at, updated_at) "
        "SELECT CAST(:id AS uuid), CAST(:key AS varchar), CAST(:name AS varchar), CAST(:description AS text), "
        "CAST(:module AS varchar), CAST(:adapter AS varchar), CAST(:config AS jsonb), true, now(), now() "
        "WHERE NOT EXISTS (SELECT 1 FROM scan_profiles WHERE key = CAST(:key AS varchar))"
    ), [
        # Verbatim from revision 7de083dd1c5c SEED_PROFILES.
        {"id": "7b1d4a0e-0005-4f2a-9c1e-000000000005", "key": "public-cloud-cis-l1",
         "name": "Public cloud - CIS level 1 posture",
         "description": "Read-only configuration review against CIS level 1 benchmarks.",
         "module": "public_cloud", "adapter": "prowler",
         "config": '{"max_duration_minutes": 60, "checks": "cis-level-1", "regions": []}'},
        {"id": "7b1d4a0e-0006-4f2a-9c1e-000000000006", "key": "private-cloud-cis",
         "name": "Private cloud - Kubernetes CIS posture",
         "description": "Read-only cluster configuration review against the CIS Kubernetes benchmark.",
         "module": "private_cloud", "adapter": "kubescape",
         "config": '{"max_duration_minutes": 60, "framework": "cis", "namespaces": []}'},
    ])
