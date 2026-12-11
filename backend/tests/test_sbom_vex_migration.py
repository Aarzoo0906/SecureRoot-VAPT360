"""VEX migration a4c6e8f0b2d1 (Phase 2B): offline checks.

NO DATABASE IS USED: upgrade()/downgrade() are rendered with Alembic's offline
mode into memory. Run with --noconftest.

Checked: linear head, only the five VEX tables with their indexes, the tenant
RLS policy on every table, exact grants (no DELETE on documents, statements,
decisions or decision history; the worker and PUBLIC get nothing), tables ==
models, and every identifier within PostgreSQL's 63-character limit.
"""
from __future__ import annotations

import importlib.util
import io
import re

from tests import phase2_completion_changes as later
import pytest
from alembic.config import Config
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import CheckConstraint, UniqueConstraint
from sqlalchemy.dialects import postgresql

from app.core.config import BACKEND_DIR
from app.models import Base

REVISION, PREVIOUS = "a4c6e8f0b2d1", "e3b5d7f9a1c4"
TABLES = ("vex_documents", "vex_statements", "vex_statement_components", "vex_decisions", "vex_decision_events")
TENANT = ("app_current_scope() = 'tenant' AND organization_id = app_current_org() AND project_id IN "
          "(SELECT p.id FROM projects p WHERE p.organization_id = app_current_org())")
VERSIONS = BACKEND_DIR / "alembic" / "versions"
DIALECT = postgresql.dialect()
_spec = importlib.util.spec_from_file_location("sbom_vex_migration", next(VERSIONS.glob(f"*-{REVISION}_sbom_vex.py")))
migration = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(migration)


def _render(step):
    buffer = io.StringIO()
    ctx = MigrationContext.configure(dialect_name="postgresql", opts={"as_sql": True, "output_buffer": buffer})
    tables, indexes = {}, {}
    with Operations.context(ctx) as ops:
        create_table, create_index = ops.create_table, ops.create_index

        def _create_table(name, *columns, **kw):
            tables[name] = table = create_table(name, *columns, **kw)
            return table

        def _create_index(name, table_name, columns, **kw):
            where = kw.get("postgresql_where")
            indexes[str(name)] = (table_name, list(columns), bool(kw.get("unique")), None if where is None else str(where))
            return create_index(name, table_name, columns, **kw)

        ops.create_table, ops.create_index = _create_table, _create_index
        step()
    return [" ".join(s.split()) for s in buffer.getvalue().split(";\n") if s.strip()], tables, indexes


UP, UP_TABLES, UP_INDEXES = _render(migration.upgrade)
DOWN, _, _ = _render(migration.downgrade)
_T = "|".join(TABLES)


def test_revision_chain_is_linear_with_this_revision_as_head():
    assert (migration.revision, migration.down_revision) == (REVISION, PREVIOUS)
    assert migration.branch_labels is None and migration.depends_on is None
    script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / "alembic.ini")))
    # Phase 2 completion (b6d8f0a2c4e6) follows this revision; the history stays linear.
    assert len(script.get_heads()) == 1
    assert [r.revision for r in script.walk_revisions() if r.down_revision == REVISION] == ["b6d8f0a2c4e6"]


def test_upgrade_touches_only_vex_objects():
    allowed = [re.compile(rf"^CREATE TABLE ({_T}) \("), re.compile(rf"^CREATE (UNIQUE )?INDEX [a-z0-9_]+ ON ({_T}) "),
               re.compile(rf"^ALTER TABLE ({_T}) ENABLE ROW LEVEL SECURITY$"),
               re.compile(rf"^CREATE POLICY tenant_isolation ON ({_T}) USING "),
               re.compile(rf"^REVOKE ALL ON ({_T}) FROM PUBLIC$"),
               re.compile(r"^DO \$\$ BEGIN IF EXISTS \(SELECT 1 FROM pg_roles WHERE rolname = '(vapt360_app|vapt360_worker)'\) THEN "
                          rf"(REVOKE ALL|GRANT [A-Z, ]+) ON ({_T}) (FROM|TO) (vapt360_app|vapt360_worker); END IF; END \$\$$")]
    for s in UP:
        assert any(p.match(s) for p in allowed), s
    assert not re.search(r"\b(DROP|TRUNCATE|INSERT\s+INTO|DELETE\s+FROM|ALTER\s+DEFAULT|ALTER\s+ROLE|CREATE\s+ROLE|"
                         r"CREATE\s+(OR\s+REPLACE\s+)?FUNCTION)\b", "\n".join(UP), re.I)
    assert [re.match(r"^CREATE TABLE (\w+) ", s).group(1) for s in UP if s.startswith("CREATE TABLE")] == list(TABLES)


def test_every_table_has_rls_and_the_tenant_policy():
    for table in TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in UP
        assert f"CREATE POLICY tenant_isolation ON {table} USING ({TENANT}) WITH CHECK ({TENANT})" in UP
    assert sum(s.startswith("CREATE POLICY") for s in UP) == len(TABLES)


def test_privileges_are_minimal_history_is_append_only_and_the_worker_gets_none():
    grants = {}
    for s in UP:
        m = re.search(r"THEN GRANT ([A-Z, ]+) ON (\w+) TO (\w+);", s)
        if m:
            grants.setdefault(m.group(3), {})[m.group(2)] = m.group(1)
    assert grants == {"vapt360_app": {"vex_documents": "SELECT, INSERT, UPDATE",
                                      "vex_statements": "SELECT, INSERT, UPDATE",
                                      "vex_statement_components": "SELECT, INSERT, DELETE",
                                      "vex_decisions": "SELECT, INSERT, UPDATE",
                                      "vex_decision_events": "SELECT, INSERT"}}
    for table in TABLES:
        assert f"REVOKE ALL ON {table} FROM PUBLIC" in UP
        for role in ("vapt360_worker", "vapt360_app"):
            assert (f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
                    f"REVOKE ALL ON {table} FROM {role}; END IF; END $$") in UP
    assert not [s for s in UP if re.search(r"\bGRANT\b.*\bTO (vapt360_worker|PUBLIC)\b", s)]
    assert not [s for s in UP if "GRANT" in s and re.search(r"\b(TRUNCATE|REFERENCES|TRIGGER)\b", s)]


def test_the_worker_privilege_baseline_does_not_mention_vex_tables():
    least = next(VERSIONS.glob("*-f1b3d5e7a9c2_database_least_privilege.py"))
    spec = importlib.util.spec_from_file_location("least_priv_2b", least)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert not set(module.WORKER_GRANTS) & set(TABLES)


def _norm(sql) -> str:
    return " ".join(str(sql).split())


def _columns(table):
    return {c.name: (c.type.compile(dialect=DIALECT), c.nullable,
                     None if c.server_default is None else _norm(getattr(c.server_default.arg, "text", c.server_default.arg)))
            for c in table.columns}


def _constraints(table):
    fks = {str(fk.name): ([c.name for c in fk.columns], [e.target_fullname for e in fk.elements], fk.ondelete)
           for fk in table.foreign_key_constraints}
    uniques = {str(c.name): [col.name for col in c.columns] for c in table.constraints if isinstance(c, UniqueConstraint)}
    checks = {str(c.name): _norm(c.sqltext) for c in table.constraints if isinstance(c, CheckConstraint)}
    return {"pk": (str(table.primary_key.name), [c.name for c in table.primary_key.columns]), "fks": fks,
            "uniques": uniques, "checks": checks}


@pytest.mark.parametrize("name", TABLES)
def test_migration_tables_match_the_models(name):
    # Compared with the model as of this revision: minus exactly what b6d8f0a2c4e6 adds (tests/phase2_completion_changes.py).
    assert _columns(UP_TABLES[name]) == later.columns_before(name, _columns(Base.metadata.tables[name]))
    assert _constraints(UP_TABLES[name]) == later.constraints_before(name, _constraints(Base.metadata.tables[name]))


def test_migration_indexes_match_the_models():
    expected = {}
    for name in TABLES:
        for index in Base.metadata.tables[name].indexes:
            where = index.dialect_options["postgresql"]["where"]
            expected[str(index.name)] = (name, [c.name for c in index.columns], bool(index.unique),
                                         None if where is None else str(where))
    assert UP_INDEXES == later.indexes_before(expected)


def test_downgrade_drops_only_vex_objects_children_first():
    for s in DOWN:
        assert re.match(rf"^DROP (TABLE ({_T})|INDEX [a-z0-9_]+)$", s), s
    assert [s.split()[-1] for s in DOWN if s.startswith("DROP TABLE")] == list(reversed(TABLES))
    assert {s.split()[-1] for s in DOWN if s.startswith("DROP INDEX")} == set(UP_INDEXES)


def test_no_identifier_in_the_metadata_exceeds_postgresql_63_characters():
    long = [str(n) for t in Base.metadata.tables.values()
            for n in [t.name, *(c.name for c in t.constraints), *(i.name for i in t.indexes)] if n and len(str(n)) > 63]
    assert long == []


def test_source_statements_and_content_are_bounded_in_the_schema():
    checks = {str(c.name): " ".join(str(c.sqltext).split()) for t in TABLES for c in Base.metadata.tables[t].constraints
              if isinstance(c, CheckConstraint)}
    assert any("octet_length" in v and "16384" in v for v in checks.values())
    assert any("provenance" in v and "unverified" in v for v in checks.values())
