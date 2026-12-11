"""Vulnerability catalogue migration c8e1a3f5b7d9 (Phase 2A, checkpoint 2A.3): offline checks.

NO DATABASE IS USED. upgrade() and downgrade() are rendered to SQL text with
Alembic's offline mode (`as_sql`) into an in-memory buffer, exactly as
tests/test_sbom_migration.py does; nothing connects to PostgreSQL. Run with
`pytest --noconftest`.

Checked: the revision chain, that upgrade creates only the six catalogue
tables, their indexes and grants (SELECT for the application role, nothing for
the worker or PUBLIC, no row-level security), that the tables equal the models
(columns, types, nullability, defaults, keys, checks, indexes), and that
downgrade drops only catalogue objects.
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

REVISION, PREVIOUS = "c8e1a3f5b7d9", "a7c9e2f4b6d8"
TABLES = ("vuln_sync_runs", "vuln_source_records", "vuln_aliases", "vuln_affected_packages", "vuln_severities", "vuln_references")
VERSIONS = BACKEND_DIR / "alembic" / "versions"
MIGRATION_FILE = next(VERSIONS.glob(f"*-{REVISION}_vulnerability_catalogue.py"))
DIALECT = postgresql.dialect()

_spec = importlib.util.spec_from_file_location("vuln_catalogue_migration", MIGRATION_FILE)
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
    statements = [" ".join(s.split()) for s in buffer.getvalue().split(";\n") if s.strip()]
    return statements, tables, indexes


UP, UP_TABLES, UP_INDEXES = _render(migration.upgrade)
DOWN, _, _ = _render(migration.downgrade)
_T = "|".join(TABLES)


def test_revision_identifiers_and_linear_head():
    assert (migration.revision, migration.down_revision) == (REVISION, PREVIOUS)
    assert migration.branch_labels is None and migration.depends_on is None
    script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / "alembic.ini")))
    # 2A.4: the analysis tables (e3b5d7f9a1c4) follow this revision; the history stays linear.
    assert len(script.get_heads()) == 1
    assert REVISION in [r.revision for r in script.walk_revisions()]
    assert [r.revision for r in script.walk_revisions() if r.down_revision == PREVIOUS] == [REVISION]


ALLOWED_UPGRADE = [
    re.compile(rf"^CREATE TABLE ({_T}) \("),
    re.compile(rf"^CREATE INDEX [a-z0-9_]+ ON ({_T}) "),
    re.compile(rf"^REVOKE ALL ON ({_T}) FROM PUBLIC$"),
    re.compile(r"^DO \$\$ BEGIN IF EXISTS \(SELECT 1 FROM pg_roles WHERE rolname = '(vapt360_app|vapt360_worker)'\) THEN "
               rf"(REVOKE ALL|GRANT SELECT) ON ({_T}) (FROM|TO) (vapt360_app|vapt360_worker); END IF; END \$\$$"),
]


def test_upgrade_touches_only_catalogue_objects_and_creates_exactly_six_tables():
    for statement in UP:
        assert any(p.match(statement) for p in ALLOWED_UPGRADE), statement
    joined = "\n".join(UP)
    assert not re.search(r"\b(DROP|TRUNCATE|UPDATE\s+\w+\s+SET|INSERT\s+INTO|DELETE\s+FROM|ALTER\s+DEFAULT|ALTER\s+ROLE|"
                         r"CREATE\s+ROLE|CREATE\s+POLICY|ROW\s+LEVEL\s+SECURITY|CREATE\s+(OR\s+REPLACE\s+)?FUNCTION)\b", joined, re.I)
    created = [re.match(r"^CREATE TABLE (\w+) ", s).group(1) for s in UP if s.startswith("CREATE TABLE")]
    assert created == list(TABLES) and set(UP_TABLES) == set(TABLES)


def test_application_role_may_only_read_and_the_worker_and_public_get_nothing():
    grants = {}
    for s in UP:
        m = re.search(r"THEN GRANT ([A-Z, ]+) ON (\w+) TO (\w+);", s)
        if m:
            grants.setdefault(m.group(3), {})[m.group(2)] = m.group(1)
    assert grants == {"vapt360_app": {t: "SELECT" for t in TABLES}}
    for table in TABLES:
        assert f"REVOKE ALL ON {table} FROM PUBLIC" in UP
        for role in ("vapt360_worker", "vapt360_app"):
            assert (f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
                    f"REVOKE ALL ON {table} FROM {role}; END IF; END $$") in UP
        revoke = next(i for i, s in enumerate(UP) if f"REVOKE ALL ON {table} FROM vapt360_app" in s)
        grant = next(i for i, s in enumerate(UP) if f"ON {table} TO vapt360_app" in s)
        assert revoke < grant
    assert not [s for s in UP if re.search(r"\bGRANT\b.*\bTO (vapt360_worker|PUBLIC)\b", s)]


def test_the_worker_privilege_baseline_does_not_mention_catalogue_tables():
    least = next(VERSIONS.glob("*-f1b3d5e7a9c2_database_least_privilege.py"))
    spec = importlib.util.spec_from_file_location("least_priv_2a3", least)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert not set(module.WORKER_GRANTS) & set(TABLES)


def _norm(sql) -> str:
    return " ".join(str(sql).split())


def _column_spec(table):
    return {c.name: (c.type.compile(dialect=DIALECT), c.nullable,
                     None if c.server_default is None else _norm(getattr(c.server_default.arg, "text", c.server_default.arg)))
            for c in table.columns}


def _constraint_spec(table):
    fks = {str(fk.name): ([c.name for c in fk.columns], [e.target_fullname for e in fk.elements], fk.ondelete)
           for fk in table.foreign_key_constraints}
    uniques = {str(c.name): [col.name for col in c.columns] for c in table.constraints if isinstance(c, UniqueConstraint)}
    checks = {str(c.name): _norm(c.sqltext) for c in table.constraints if isinstance(c, CheckConstraint)}
    return {"pk": (str(table.primary_key.name), [c.name for c in table.primary_key.columns]),
            "fks": fks, "uniques": uniques, "checks": checks}


@pytest.mark.parametrize("name", TABLES)
def test_migration_columns_match_the_model(name):
    # As of this revision: minus exactly what b6d8f0a2c4e6 adds (tests/phase2_completion_changes.py).
    assert _column_spec(UP_TABLES[name]) == later.columns_before(name, _column_spec(Base.metadata.tables[name]))


@pytest.mark.parametrize("name", TABLES)
def test_migration_constraints_match_the_model(name):
    assert _constraint_spec(UP_TABLES[name]) == later.constraints_before(name, _constraint_spec(Base.metadata.tables[name]))


def test_migration_indexes_match_the_models():
    expected = {}
    for name in TABLES:
        for index in Base.metadata.tables[name].indexes:
            where = index.dialect_options["postgresql"]["where"]
            expected[str(index.name)] = (name, [c.name for c in index.columns], bool(index.unique),
                                         None if where is None else str(where))
    assert UP_INDEXES == expected


def test_downgrade_drops_only_catalogue_objects_children_first():
    for statement in DOWN:
        assert re.match(rf"^DROP (TABLE ({_T})|INDEX [a-z0-9_]+)$", statement), statement
    assert [s.split()[-1] for s in DOWN if s.startswith("DROP TABLE")] == list(reversed(TABLES))
    assert {s.split()[-1] for s in DOWN if s.startswith("DROP INDEX")} == set(UP_INDEXES)
