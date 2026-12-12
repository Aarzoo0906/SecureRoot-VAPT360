"""Migration d3f5b7c9e1a2 (planner-statistics maintenance) rendered offline for PostgreSQL - no database.

The security-relevant shape of the revision, checked statement by statement: one unprivileged role, ownership of
exactly five tables, a SECURITY DEFINER function with a fixed search_path and fixed scopes, EXECUTE for vapt360_app
only, and a downgrade that restores ownership and keeps the cluster-wide role.
"""
import importlib.util
import io
import re

from alembic.config import Config
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from app.core.config import BACKEND_DIR

VERSIONS = BACKEND_DIR / "alembic" / "versions"
FILE = next(VERSIONS.glob("*-d3f5b7c9e1a2_statistics_maintenance.py"))
_spec = importlib.util.spec_from_file_location("stats_migration", FILE)
migration = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(migration)
TABLES = ("sbom_components", "sbom_vulnerability_component_results", "sbom_component_vulnerability_matches",
          "vex_statements", "vex_statement_components")
FN = "public.sbom_refresh_planner_statistics(text, bigint, bigint)"


def _render(fn) -> str:
    buffer = io.StringIO()
    ctx = MigrationContext.configure(dialect_name="postgresql", opts={"as_sql": True, "output_buffer": buffer})
    with Operations.context(ctx):
        fn()
    return buffer.getvalue()


UP, DOWN = _render(migration.upgrade), _render(migration.downgrade)


def test_revision_is_the_single_linear_head_after_phase2_completion():
    assert (migration.revision, migration.down_revision) == ("d3f5b7c9e1a2", "b6d8f0a2c4e6")
    assert migration.branch_labels is None and migration.depends_on is None
    script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / "alembic.ini")))
    # Phase 3 (e5a7c9b1d3f4) then notifications (f2c4e6a8b0d3) follow this one; the history stays a single line.
    assert script.get_heads() == ["f2c4e6a8b0d3"] and script.get_revision("f2c4e6a8b0d3").down_revision == "e5a7c9b1d3f4"
    assert script.get_revision("e5a7c9b1d3f4").down_revision == "d3f5b7c9e1a2"


def test_the_role_is_created_unprivileged_and_an_existing_privileged_role_is_refused():
    assert "CREATE ROLE vapt360_stats_maint NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT" in UP
    assert "r.rolsuper OR r.rolcanlogin OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolreplication" in UP
    assert "has role memberships; refusing" in UP
    # never a membership or privilege grant TO the role, never an attribute change, never a password
    assert not re.search(r"\bGRANT\b[^;]*\bTO vapt360_stats_maint\b", UP)
    assert "ALTER ROLE" not in UP and "PASSWORD" not in UP
    assert UP.count("CREATE ROLE") == 1


def test_ownership_moves_for_exactly_the_five_tables_and_only_from_the_migration_owner():
    owners = re.findall(r"ALTER TABLE public\.(\w+) OWNER TO vapt360_stats_maint", UP)
    assert sorted(owners) == sorted(TABLES)
    assert "are not all owned by the migration owner; refusing" in UP
    assert not re.search(r"ALTER (DATABASE|SCHEMA)\b", UP + DOWN)
    # everything the role owns: the five tables and the two functions, nothing else
    assert len(re.findall(r"OWNER TO vapt360_stats_maint", UP)) == len(TABLES) + 2
    assert not re.search(r"\bDROP (TABLE|POLICY|ROLE)\b|ROW LEVEL SECURITY|CREATE POLICY|\bREVOKE\b[^;]*\bON (TABLE )?public\.\w+ FROM", UP)


def test_the_function_is_hardened_and_executable_only_by_the_application_role():
    assert "SECURITY DEFINER" in UP and UP.count("SET search_path = pg_catalog, pg_temp") == 2
    assert f"ALTER FUNCTION {FN} OWNER TO vapt360_stats_maint" in UP
    assert f"REVOKE ALL ON FUNCTION {FN} FROM PUBLIC" in UP
    assert f"GRANT EXECUTE ON FUNCTION {FN} TO vapt360_app" in UP
    assert "REVOKE ALL ON FUNCTION public.sbom_statistics_maintenance_decision(real, boolean, bigint) FROM PUBLIC" in UP
    assert len(re.findall(r"GRANT EXECUTE", UP)) == 1 and "vapt360_worker" not in UP


def test_the_function_body_has_fixed_scopes_and_no_input_in_dynamic_sql():
    body = migration.REFRESH
    assert "p_scope = 'analysis'" in body and "p_scope = 'vex'" in body and "unknown statistics-maintenance scope" in body
    tables = re.findall(r"'(public\.\w+)'::regclass", body)
    assert sorted(set(tables)) == sorted(f"public.{t}" for t in TABLES)
    dynamic = re.findall(r"EXECUTE format\('([^']*)', (\w+)\)", body)
    assert dynamic == [("LOCK TABLE %s IN SHARE UPDATE EXCLUSIVE MODE NOWAIT", "v_rel"), ("ANALYZE (SKIP_LOCKED) %s", "v_rel")]
    assert "p_scope" not in "".join(re.findall(r"EXECUTE[^;]*;", body))
    assert "WHEN lock_not_available THEN outcome := 'skipped_locked'" in body


def test_downgrade_drops_the_functions_restores_the_owner_and_keeps_the_role():
    assert "DROP FUNCTION IF EXISTS public.sbom_refresh_planner_statistics(text, bigint, bigint)" in DOWN
    assert "DROP FUNCTION IF EXISTS public.sbom_statistics_maintenance_decision(real, boolean, bigint)" in DOWN
    # offline rendering escapes % as %%
    assert "ALTER TABLE public.%%I OWNER TO %%I" in DOWN and "tablename = 'alembic_version'" in DOWN
    assert "DROP ROLE" not in DOWN and "DROP TABLE" not in DOWN
