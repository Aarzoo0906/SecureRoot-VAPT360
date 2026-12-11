"""worker under row-level security: no BYPASSRLS, queue-only scope, per-job tenant context

Revision ID: f9b2d6e4a8c3
Revises: e7a3b5c9d1f4
Create Date: 2026-11-23 16:00:00

Approval 2 (2026-11-23): the scanner worker must not bypass row-level
security. It now works in two phases:

* Queue phase, scope 'worker' (only for the vapt360_worker role): it may
  SELECT and UPDATE scan_jobs of any organisation (claim, lease renewal,
  cancellation check, expired-lease recovery) and INSERT platform audit
  events (organization_id IS NULL: worker.registered/stopped/...). Nothing
  else: no findings, assets, authorizations, users or reports.
* Job phase, scope 'tenant' with the job's organisation (resolved through
  scan_job_organization(), a SECURITY DEFINER lookup that returns one UUID):
  the ordinary tenant_isolation policies apply.

The worker role also loses EXECUTE on platform_org_stats() (not needed).
No data is touched.

D-24 (2026-12-09): the downgrade runs ALTER ROLE vapt360_worker BYPASSRLS. Roles are
CLUSTER-wide, so that would remove row-level security from the scanner worker in EVERY
database on the server (vapt360, vapt360_test, ...), not only the one being downgraded.
The downgrade therefore refuses (fail-closed, before any statement) unless the operator
sets VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE=1 - only on a dedicated, disposable
cluster. Recovery if it ever ran on a shared cluster: ALTER ROLE vapt360_worker NOBYPASSRLS;
then verify rolbypassrls = false (docs/phase1-3-migration-procedure.md, section 8).
The upgrade is unchanged.
"""
import os
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'f9b2d6e4a8c3'
down_revision: Union[str, Sequence[str], None] = 'e7a3b5c9d1f4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

WORKER = "app_current_scope() = 'worker'"

JOB_ORG = """
CREATE OR REPLACE FUNCTION scan_job_organization(job uuid)
RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT p.organization_id FROM scan_jobs j JOIN projects p ON p.id = j.project_id WHERE j.id = job
$$;
REVOKE ALL ON FUNCTION scan_job_organization(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION scan_job_organization(uuid) TO vapt360_worker;
"""


def upgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("ALTER ROLE vapt360_worker NOBYPASSRLS"))
    bind.execute(sa.text(f"CREATE POLICY worker_queue_select ON scan_jobs FOR SELECT TO vapt360_worker USING ({WORKER})"))
    bind.execute(sa.text(f"CREATE POLICY worker_queue_update ON scan_jobs FOR UPDATE TO vapt360_worker "
                         f"USING ({WORKER}) WITH CHECK ({WORKER})"))
    bind.execute(sa.text(f"CREATE POLICY worker_platform_audit ON audit_events FOR INSERT TO vapt360_worker "
                         f"WITH CHECK (organization_id IS NULL AND {WORKER})"))
    bind.execute(sa.text(JOB_ORG))
    bind.execute(sa.text("REVOKE EXECUTE ON FUNCTION platform_org_stats() FROM vapt360_worker"))


# D-24: explicit, narrow, default-off override for the cluster-wide role change in downgrade().
DOWNGRADE_OVERRIDE_ENV = "VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE"


def downgrade() -> None:
    if os.environ.get(DOWNGRADE_OVERRIDE_ENV) != "1":
        raise RuntimeError(
            "refused (D-24): downgrading f9b2d6e4a8c3 runs ALTER ROLE vapt360_worker BYPASSRLS, which removes "
            "row-level security from the scanner worker in every database on this PostgreSQL server. Use a "
            f"dedicated disposable cluster and set {DOWNGRADE_OVERRIDE_ENV}=1, or restore from backup instead.")
    bind = op.get_bind()
    bind.execute(sa.text("GRANT EXECUTE ON FUNCTION platform_org_stats() TO vapt360_worker"))
    bind.execute(sa.text("DROP FUNCTION IF EXISTS scan_job_organization(uuid)"))
    bind.execute(sa.text("DROP POLICY IF EXISTS worker_platform_audit ON audit_events"))
    bind.execute(sa.text("DROP POLICY IF EXISTS worker_queue_update ON scan_jobs"))
    bind.execute(sa.text("DROP POLICY IF EXISTS worker_queue_select ON scan_jobs"))
    bind.execute(sa.text("ALTER ROLE vapt360_worker BYPASSRLS"))
