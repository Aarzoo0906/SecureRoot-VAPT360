"""SBOM migration a7c9e2f4b6d8 (Phase 1, checkpoint 2): offline checks.

NO DATABASE IS USED. The migration's upgrade() and downgrade() are rendered
to SQL text with Alembic's offline mode (`as_sql`, the same mechanism as
`alembic upgrade --sql`) into an in-memory buffer; nothing connects to
PostgreSQL. The file therefore also runs with `pytest --noconftest`, which
skips the suite's test-database migration.

Checked: revision chain, that upgrade creates only the three SBOM tables and
their indexes, RLS policies and grants, that the tables it builds are exactly
the models (columns, types, nullability, defaults, keys, checks, indexes), and
that downgrade drops only SBOM objects.
"""
from __future__ import annotations

import importlib.util
import io
import re

import pytest
from alembic.config import Config
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import CheckConstraint, UniqueConstraint
from sqlalchemy.dialects import postgresql

from app.core.config import BACKEND_DIR
from app.models import Base

REVISION, PREVIOUS = "a7c9e2f4b6d8", "f1b3d5e7a9c2"
TABLES = ("sbom_documents", "sbom_components", "sbom_dependencies")
VERSIONS = BACKEND_DIR / "alembic" / "versions"
MIGRATION_FILE = next(VERSIONS.glob(f"*-{REVISION}_sbom_management.py"))
TENANT_PROJECT = ("app_current_scope() = 'tenant' AND project_id IN "
                  "(SELECT p.id FROM projects p WHERE p.organization_id = app_current_org())")
DIALECT = postgresql.dialect()

_spec = importlib.util.spec_from_file_location("sbom_migration", MIGRATION_FILE)
migration = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(migration)


def _render(step):
    """Run upgrade/downgrade in offline mode; return (statements, tables built, indexes created)."""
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


# ---------------------------------------------------------------- revision chain

def test_revision_identifiers():
    assert migration.revision == REVISION
    assert migration.down_revision == PREVIOUS
    assert migration.branch_labels is None and migration.depends_on is None


def test_linear_history_through_this_revision():
    # 2A.3: the vulnerability catalogue (c8e1a3f5b7d9) now follows this revision; the history stays linear.
    script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / "alembic.ini")))
    assert len(script.get_heads()) == 1
    assert REVISION in [r.revision for r in script.walk_revisions()]
    assert script.get_revision(REVISION).down_revision == PREVIOUS
    children_of_previous = [r.revision for r in script.walk_revisions() if r.down_revision == PREVIOUS]
    assert children_of_previous == [REVISION]


def test_the_worker_privilege_baseline_does_not_mention_sbom_tables():
    least = next(VERSIONS.glob("*-f1b3d5e7a9c2_database_least_privilege.py"))
    spec = importlib.util.spec_from_file_location("least_priv_cp2", least)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert not set(module.WORKER_GRANTS) & set(TABLES)


# ---------------------------------------------------------------- upgrade: only SBOM objects

ALLOWED_UPGRADE = [
    re.compile(r"^CREATE TABLE (sbom_documents|sbom_components|sbom_dependencies) \("),
    re.compile(r"^CREATE (UNIQUE )?INDEX [a-z0-9_]+ ON (sbom_documents|sbom_components|sbom_dependencies) "),
    re.compile(r"^ALTER TABLE (sbom_documents|sbom_components|sbom_dependencies) ENABLE ROW LEVEL SECURITY$"),
    re.compile(r"^CREATE POLICY tenant_isolation ON (sbom_documents|sbom_components|sbom_dependencies) USING "),
    re.compile(r"^REVOKE ALL ON (sbom_documents|sbom_components|sbom_dependencies) FROM PUBLIC$"),
    re.compile(r"^DO \$\$ BEGIN IF EXISTS \(SELECT 1 FROM pg_roles WHERE rolname = '(vapt360_app|vapt360_worker)'\) THEN "
               r"(REVOKE ALL|GRANT [A-Z, ]+) ON (sbom_documents|sbom_components|sbom_dependencies) (FROM|TO) "
               r"(vapt360_app|vapt360_worker); END IF; END \$\$$"),
]


def test_upgrade_statements_touch_only_sbom_objects():
    for statement in UP:
        assert any(p.match(statement) for p in ALLOWED_UPGRADE), statement
    joined = "\n".join(UP)
    assert not re.search(r"\b(DROP|TRUNCATE|UPDATE\s+\w+\s+SET|INSERT\s+INTO|DELETE\s+FROM|ALTER\s+DEFAULT|"
                         r"ALTER\s+ROLE|CREATE\s+ROLE|CREATE\s+(OR\s+REPLACE\s+)?FUNCTION)\b", joined, re.I)


def test_upgrade_creates_exactly_the_three_tables():
    created = [re.match(r"^CREATE TABLE (\w+) ", s).group(1) for s in UP if s.startswith("CREATE TABLE")]
    assert created == list(TABLES)
    assert set(UP_TABLES) == set(TABLES)


def test_every_table_gets_rls_and_the_tenant_project_policy():
    for table in TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in UP
        policy = [s for s in UP if s.startswith(f"CREATE POLICY tenant_isolation ON {table} ")]
        assert policy == [f"CREATE POLICY tenant_isolation ON {table} USING ({TENANT_PROJECT}) WITH CHECK ({TENANT_PROJECT})"]
    assert sum(s.startswith("CREATE POLICY") for s in UP) == 3


def test_privileges_are_exact_and_the_worker_gets_none():
    grants = {}
    for s in UP:
        m = re.search(r"THEN GRANT ([A-Z, ]+) ON (\w+) TO (\w+);", s)
        if m:
            grants.setdefault(m.group(3), {})[m.group(2)] = m.group(1)
    assert grants == {"vapt360_app": {"sbom_documents": "SELECT, INSERT, UPDATE, DELETE",
                                      "sbom_components": "SELECT, INSERT", "sbom_dependencies": "SELECT, INSERT"}}
    for table in TABLES:
        assert f"REVOKE ALL ON {table} FROM PUBLIC" in UP
        for role in ("vapt360_worker", "vapt360_app"):
            revoke = (f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
                      f"REVOKE ALL ON {table} FROM {role}; END IF; END $$")
            assert revoke in UP, (table, role)
        # The revoke for the application role comes before its grant.
        app_revoke = next(i for i, s in enumerate(UP) if f"REVOKE ALL ON {table} FROM vapt360_app" in s)
        app_grant = next(i for i, s in enumerate(UP) if f"ON {table} TO vapt360_app" in s)
        assert app_revoke < app_grant
    assert not [s for s in UP if re.search(r"\bGRANT\b.*\bTO (vapt360_worker|PUBLIC)\b", s)]
    assert not [s for s in UP if re.search(r"\b(TRUNCATE|REFERENCES|TRIGGER)\b", s) and "GRANT" in s]


# ---------------------------------------------------------------- migration == models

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
    assert _column_spec(UP_TABLES[name]) == _column_spec(Base.metadata.tables[name])


@pytest.mark.parametrize("name", TABLES)
def test_migration_constraints_match_the_model(name):
    assert _constraint_spec(UP_TABLES[name]) == _constraint_spec(Base.metadata.tables[name])


def test_migration_indexes_match_the_models():
    expected = {}
    for name in TABLES:
        for index in Base.metadata.tables[name].indexes:
            where = index.dialect_options["postgresql"]["where"]
            expected[str(index.name)] = (name, [c.name for c in index.columns], bool(index.unique),
                                         None if where is None else str(where))
    assert UP_INDEXES == expected


# ---------------------------------------------------------------- downgrade: only SBOM objects

def test_downgrade_drops_only_sbom_objects_in_dependency_order():
    for statement in DOWN:
        assert re.match(r"^DROP (TABLE (sbom_documents|sbom_components|sbom_dependencies)|INDEX [a-z0-9_]+)$", statement), statement
    dropped_tables = [s.split()[-1] for s in DOWN if s.startswith("DROP TABLE")]
    assert dropped_tables == ["sbom_dependencies", "sbom_components", "sbom_documents"]
    dropped_indexes = {s.split()[-1] for s in DOWN if s.startswith("DROP INDEX")}
    assert dropped_indexes == set(UP_INDEXES)
