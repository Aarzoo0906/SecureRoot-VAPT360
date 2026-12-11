"""Planner-statistics maintenance for the large shared SBOM/VEX tables (least privilege)

Revision ID: d3f5b7c9e1a2
Revises: b6d8f0a2c4e6
Create Date: 2026-12-04 10:00:00

Why (2026-12-04 investigation, disposable database): a 5,000-row project import into ~100,000-row shared tables never
reaches PostgreSQL's auto-analyse threshold (50 + 10 % of the table), so the new project's prioritised list ran
~13.7 s until an explicit ANALYZE (then ~0.55 s). The application role cannot ANALYZE (PostgreSQL 16: owner only;
the attempt is skipped with a WARNING, not an error).

What this revision does (nothing else):

* Role `vapt360_stats_maint` (cluster-wide, created only if absent): NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOBYPASSRLS NOREPLICATION NOINHERIT, member of no role. If a role of that name already exists with any other
  attribute or any membership, the upgrade REFUSES (it never reuses a privileged role).
* Ownership of exactly five tables moves from the migration owner to that role: sbom_components,
  sbom_vulnerability_component_results, sbom_component_vulnerability_matches, vex_statements,
  vex_statement_components. The upgrade REFUSES unless all five are currently owned by the migration owner (the
  owner of alembic_version). PostgreSQL rewrites each table's ACL for the new owner, so every existing grant
  (vapt360_app's, vapt360_worker's none) is preserved; RLS policies, indexes and constraints belong to the table
  and are unchanged. No sequence is involved (UUID keys). The database, the schema and every other table keep their
  owner. ALTER TABLE ... OWNER takes a brief ACCESS EXCLUSIVE lock on each table while the migration runs.
* `public.sbom_statistics_maintenance_decision(real, boolean, bigint)`: the pure threshold rule (IMMUTABLE).
* `public.sbom_refresh_planner_statistics(scope text, primary_rows bigint, secondary_rows bigint)`: SECURITY
  DEFINER, owned by vapt360_stats_maint, `SET search_path = pg_catalog, pg_temp`. Two fixed scopes ('analysis',
  'vex') map to fixed, schema-qualified table lists; there is no table-name, schema or SQL input. For each table it
  applies the decision rule and, when needed, takes the table's ANALYZE lock with LOCK ... NOWAIT (so a concurrent
  ANALYZE/VACUUM is reported as 'skipped_locked', never waited for and never reported as analysed) and runs
  ANALYZE (SKIP_LOCKED). It returns one row per table with the actual outcome.
  EXECUTE: vapt360_app only (REVOKE ALL FROM PUBLIC; vapt360_worker nothing).

The application calls the function only after a successful vulnerability-analysis or VEX-import commit, in a
separate short transaction, and only while FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED is true (default false).
With the flag off this revision changes no behaviour.

Downgrade: drops both functions and returns the five tables to the migration owner (the owner of alembic_version).
The role is cluster-wide and may be used by another database of the same cluster, so - like c3f9a7d2e5b8 - it is
intentionally NOT dropped; drop it manually (DROP ROLE vapt360_stats_maint) once no database uses it.
NOT applied to vapt360 or vapt360_test by this change.
"""
from typing import Sequence, Union

from alembic import op

revision: str = 'd3f5b7c9e1a2'
down_revision: Union[str, Sequence[str], None] = 'b6d8f0a2c4e6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

APP = "vapt360_app"
MAINT = "vapt360_stats_maint"
TABLES = ("sbom_components", "sbom_vulnerability_component_results", "sbom_component_vulnerability_matches",
          "vex_statements", "vex_statement_components")
MIGRATION_OWNER = "(SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'alembic_version')"
# Threshold (2026-12-04 benchmark, docs/phase2-completion.md "Statistics maintenance"): analyse when at least
# MIN_ROWS rows changed AND (the table has never been analysed OR the change is at least FRACTION of its rows).
MIN_ROWS = 1000
FRACTION = "0.01"

DECISION = f"""
CREATE FUNCTION public.sbom_statistics_maintenance_decision(p_reltuples real, p_analysed_ever boolean, p_changed bigint)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE
    WHEN p_changed IS NULL OR p_changed < {MIN_ROWS} THEN 'not_needed'
    WHEN p_reltuples IS NULL OR p_reltuples < 0 OR NOT coalesce(p_analysed_ever, false) THEN 'missing_statistics'
    WHEN p_changed >= greatest({MIN_ROWS}::bigint, ceil({FRACTION} * p_reltuples)::bigint) THEN 'threshold_reached'
    ELSE 'not_needed'
  END
$$
"""

REFRESH = f"""
CREATE FUNCTION public.sbom_refresh_planner_statistics(p_scope text, p_primary_rows bigint, p_secondary_rows bigint)
RETURNS TABLE (table_name text, outcome text, reltuples_before real, changed_rows bigint, threshold bigint)
LANGUAGE plpgsql SECURITY DEFINER VOLATILE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_targets regclass[];
  v_rows bigint[];
  i integer;
  v_rel regclass;
  v_tuples real;
  v_mod bigint;
  v_ever boolean;
  v_changed bigint;
  v_decision text;
BEGIN
  IF p_primary_rows IS NULL OR p_secondary_rows IS NULL OR p_primary_rows < 0 OR p_secondary_rows < 0
     OR p_primary_rows > 1000000000 OR p_secondary_rows > 1000000000 THEN
    RAISE EXCEPTION 'invalid row counts' USING ERRCODE = '22023';
  END IF;
  -- Fixed scopes -> fixed, schema-qualified tables. Rows written by the calling operation itself (whose committed
  -- counts may not be flushed to pg_stat yet) are passed in; NULL = evaluate the table's own counters only.
  IF p_scope = 'analysis' THEN
    v_targets := ARRAY['public.sbom_components'::regclass, 'public.sbom_vulnerability_component_results'::regclass,
                       'public.sbom_component_vulnerability_matches'::regclass];
    v_rows := ARRAY[NULL::bigint, p_primary_rows, p_secondary_rows];
  ELSIF p_scope = 'vex' THEN
    v_targets := ARRAY['public.vex_statements'::regclass, 'public.vex_statement_components'::regclass];
    v_rows := ARRAY[p_primary_rows, p_secondary_rows];
  ELSE
    RAISE EXCEPTION 'unknown statistics-maintenance scope' USING ERRCODE = '22023';
  END IF;
  FOR i IN 1 .. array_length(v_targets, 1) LOOP
    v_rel := v_targets[i];
    SELECT c.reltuples, coalesce(s.n_mod_since_analyze, 0),
           (s.last_analyze IS NOT NULL OR s.last_autoanalyze IS NOT NULL)
      INTO v_tuples, v_mod, v_ever
      FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_stat_all_tables s ON s.relid = c.oid
     WHERE c.oid = v_rel;
    v_changed := greatest(v_mod, coalesce(v_rows[i], 0));
    v_decision := public.sbom_statistics_maintenance_decision(v_tuples, v_ever, v_changed);
    table_name := v_rel::text;
    reltuples_before := v_tuples;
    changed_rows := v_changed;
    threshold := greatest({MIN_ROWS}::bigint, ceil({FRACTION} * greatest(v_tuples, 0))::bigint);
    IF v_decision = 'not_needed' THEN
      outcome := 'not_needed';
    ELSE
      BEGIN
        EXECUTE format('LOCK TABLE %s IN SHARE UPDATE EXCLUSIVE MODE NOWAIT', v_rel);
        EXECUTE format('ANALYZE (SKIP_LOCKED) %s', v_rel);
        outcome := 'analysed';
      EXCEPTION
        WHEN lock_not_available THEN outcome := 'skipped_locked';
        WHEN insufficient_privilege THEN outcome := 'denied';
      END;
    END IF;
    RETURN NEXT;
  END LOOP;
END
$fn$
"""


def upgrade() -> None:
    # ---- the maintenance role: created if absent; an existing one must be exactly as unprivileged
    op.execute(f"""
DO $$
DECLARE r pg_roles%ROWTYPE;
BEGIN
  SELECT * INTO r FROM pg_roles WHERE rolname = '{MAINT}';
  IF NOT FOUND THEN
    CREATE ROLE {MAINT} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT;
  ELSIF r.rolsuper OR r.rolcanlogin OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolreplication
        OR r.rolinherit THEN
    RAISE EXCEPTION 'role {MAINT} exists with unexpected attributes; refusing to use it';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid WHERE g.rolname = '{MAINT}')
     OR EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = '{MAINT}') THEN
    RAISE EXCEPTION 'role {MAINT} has role memberships; refusing to use it';
  END IF;
END $$""")
    # ---- ownership of exactly the five tables (refuse if any is not owned by the migration owner)
    names = ", ".join(f"'{t}'" for t in TABLES)
    op.execute(f"""
DO $$
BEGIN
  IF (SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename IN ({names})
        AND tableowner = {MIGRATION_OWNER}) <> {len(TABLES)} THEN
    RAISE EXCEPTION 'the statistics-maintenance tables are not all owned by the migration owner; refusing';
  END IF;
END $$""")
    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} OWNER TO {MAINT}")
    # ---- functions
    op.execute(DECISION)
    op.execute(f"ALTER FUNCTION public.sbom_statistics_maintenance_decision(real, boolean, bigint) OWNER TO {MAINT}")
    op.execute("REVOKE ALL ON FUNCTION public.sbom_statistics_maintenance_decision(real, boolean, bigint) FROM PUBLIC")
    op.execute(REFRESH)
    op.execute(f"ALTER FUNCTION public.sbom_refresh_planner_statistics(text, bigint, bigint) OWNER TO {MAINT}")
    op.execute("REVOKE ALL ON FUNCTION public.sbom_refresh_planner_statistics(text, bigint, bigint) FROM PUBLIC")
    op.execute(f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP}') THEN "
               f"GRANT EXECUTE ON FUNCTION public.sbom_refresh_planner_statistics(text, bigint, bigint) TO {APP}; "
               f"END IF; END $$")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS public.sbom_refresh_planner_statistics(text, bigint, bigint)")
    op.execute("DROP FUNCTION IF EXISTS public.sbom_statistics_maintenance_decision(real, boolean, bigint)")
    tables = ", ".join(f"'{t}'" for t in TABLES)
    op.execute(f"""
DO $$
DECLARE t text; o name := {MIGRATION_OWNER};
BEGIN
  FOREACH t IN ARRAY ARRAY[{tables}] LOOP
    EXECUTE format('ALTER TABLE public.%I OWNER TO %I', t, o);
  END LOOP;
END $$""")
    # The role is cluster-wide and intentionally kept (see the module docstring).
