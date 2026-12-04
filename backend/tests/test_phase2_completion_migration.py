"""Migration b6d8f0a2c4e6 (Phase 2 completion) rendered offline for PostgreSQL - no database (--noconftest).

Proves: it is the single head after a4c6e8f0b2d1; upgrade touches only the listed objects and never drops data
(only the constraints/index it replaces); every new table has the right RLS/privileges; the changes it makes to
earlier tables are exactly tests/phase2_completion_changes.py; downgrade refuses incompatible rows before
reversing. Applying it on PostgreSQL (up, down, up) is covered by the guarded disposable-database run.
"""
from __future__ import annotations

import importlib.util
import io
import re
from pathlib import Path

from alembic.config import Config
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from app.db.base import Base
from app.models import *  # noqa: F401,F403 - populate the metadata
from tests import phase2_completion_changes as later

BACKEND_DIR = Path(__file__).resolve().parents[1]
VERSIONS = BACKEND_DIR / "alembic" / "versions"
FILE = next(VERSIONS.glob("*-b6d8f0a2c4e6_phase2_completion.py"))
_spec = importlib.util.spec_from_file_location("p2c_migration", FILE)
migration = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(migration)
NEW_TABLES = ("vuln_kev_entries", "vuln_epss_scores", "sbom_finding_links")


def _render(step) -> list[str]:
    buffer = io.StringIO()
    ctx = MigrationContext.configure(dialect_name="postgresql", opts={"as_sql": True, "output_buffer": buffer})
    with Operations.context(ctx):
        step()
    # Statements end with ";" + newline (offline rendering); DO blocks contain inner ";" on the same line.
    return [" ".join(s.split()) for s in re.split(r";[ \t]*\r?\n", buffer.getvalue()) if s.strip()]


UP, DOWN = _render(migration.upgrade), _render(migration.downgrade)


def test_single_linear_head():
    assert (migration.revision, migration.down_revision) == ("b6d8f0a2c4e6", "a4c6e8f0b2d1")
    script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / "alembic.ini")))
    # Statistics maintenance (d3f5b7c9e1a2, 2026-12-04) follows this revision; the history stays linear.
    assert len(script.get_heads()) == 1
    assert [r.revision for r in script.walk_revisions() if r.down_revision == "b6d8f0a2c4e6"] == ["d3f5b7c9e1a2"]


def test_upgrade_creates_only_the_three_tables_and_drops_nothing_but_replaced_rules():
    assert [re.match(r"^CREATE TABLE (\w+) ", s).group(1) for s in UP if s.startswith("CREATE TABLE")] == list(NEW_TABLES)
    drops = [s for s in UP if re.search(r"\bDROP\b", s)]
    assert all(re.match(r"^(ALTER TABLE \w+ DROP CONSTRAINT ck_\w+|DROP INDEX uq_vex_documents_project_sha256_completed)$", s)
               for s in drops), drops
    assert not re.search(r"\b(TRUNCATE|DELETE\s+FROM|UPDATE\s+\w+\s+SET|DROP\s+TABLE|DROP\s+COLUMN|ALTER\s+ROLE|CREATE\s+ROLE)\b",
                         "\n".join(UP), re.I)
    altered = {re.match(r"^ALTER TABLE (\w+)", s).group(1) for s in UP if s.startswith("ALTER TABLE")}
    assert altered == {"scan_jobs", "scan_profiles", "assets", "vuln_severities", "vuln_sync_runs", "vex_documents",
                       "vex_decisions", "vex_decision_events", "sbom_finding_links"}


def test_every_added_column_is_nullable():
    adds = [s for s in UP if " ADD COLUMN " in s]
    assert len(adds) == 10 and not [s for s in adds if "NOT NULL" in s]


def test_tenant_table_has_rls_and_least_privilege_and_global_tables_are_select_only():
    assert "ALTER TABLE sbom_finding_links ENABLE ROW LEVEL SECURITY" in UP
    assert any(s.startswith("CREATE POLICY tenant_isolation ON sbom_finding_links USING (app_current_scope() = 'tenant'")
               and "WITH CHECK" in s for s in UP)
    grants = [s for s in UP if "GRANT " in s and " TO " in s]
    assert sorted(re.search(r"GRANT ([A-Z, ]+) ON (\w+) TO (\w+)", s).groups() for s in grants) == [
        ("SELECT", "vuln_epss_scores", "vapt360_app"), ("SELECT", "vuln_kev_entries", "vapt360_app"),
        ("SELECT, INSERT, DELETE", "sbom_finding_links", "vapt360_app")]
    for table in NEW_TABLES:
        assert f"REVOKE ALL ON {table} FROM PUBLIC" in UP
        assert any(f"REVOKE ALL ON {table} FROM vapt360_worker" in s for s in UP)
    assert not [s for s in UP if re.search(r"GRANT .* TO (vapt360_worker|PUBLIC)", s)]


def test_new_tables_match_the_models():
    for table in NEW_TABLES:
        model = Base.metadata.tables[table]
        create = next(s for s in UP if s.startswith(f"CREATE TABLE {table} "))
        for column in model.columns:
            assert re.search(rf"\b{column.name}\b", create), (table, column.name)
        for c in model.constraints:
            name = str(c.name)
            full = name if name.startswith(("ck_", "fk_", "uq_", "pk_")) else f"ck_{table}_{name}"
            assert full in create, (table, full)


def test_changes_to_earlier_tables_are_exactly_the_documented_ones():
    for table, items in later.LATER.items():
        model = Base.metadata.tables[table]
        for column in items.get("columns", ()):
            assert f"ALTER TABLE {table} ADD COLUMN {column} " in "\n".join(UP) and column in model.columns
        for check in (*items.get("checks_added", ()), *items.get("checks_changed", ())):
            assert any(s.startswith(f"ALTER TABLE {table} ADD CONSTRAINT {check} CHECK") for s in UP), check
        for check in items.get("checks_changed", ()):
            assert f"ALTER TABLE {table} DROP CONSTRAINT {check}" in UP
        for fk in items.get("fks_added", ()):
            assert any(s.startswith(f"ALTER TABLE {table} ADD CONSTRAINT {fk} FOREIGN KEY") for s in UP)
    assert any(s.startswith("CREATE UNIQUE INDEX uq_vex_documents_project_sha256_live ON vex_documents")
               and "lifecycle_status <> 'withdrawn'" in s for s in UP)


def test_scan_module_check_accepts_sbom_and_keeps_every_old_value():
    for table in ("scan_jobs", "scan_profiles"):
        add = next(s for s in UP if s.startswith(f"ALTER TABLE {table} ADD CONSTRAINT ck_{table}_scan_module"))
        for value in ("web", "api", "mobile", "network", "public_cloud", "private_cloud", "sbom"):
            assert f"'{value}'" in add


def test_downgrade_refuses_incompatible_rows_before_changing_anything():
    first_change = next(i for i, s in enumerate(DOWN) if not s.startswith("DO $$"))
    guards = DOWN[:first_change]
    assert len(guards) == 4 and all("RAISE EXCEPTION 'downgrade refused" in s for s in guards)
    assert any("module = 'sbom'" in s for s in guards) and any("'queued', 'processing'" in s for s in guards)
    assert any("'kev', 'epss'" in s for s in guards) and any("HAVING count(*) > 1" in s for s in guards)
    assert [re.match(r"^DROP TABLE (\w+)$", s).group(1) for s in DOWN if s.startswith("DROP TABLE")] == [
        "sbom_finding_links", "vuln_epss_scores", "vuln_kev_entries"]
    assert any(s.startswith("CREATE UNIQUE INDEX uq_vex_documents_project_sha256_completed") for s in DOWN)
