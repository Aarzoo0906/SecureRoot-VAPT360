"""D-24 (2026-12-09): the downgrade of f9b2d6e4a8c3 must not silently run ALTER ROLE vapt360_worker BYPASSRLS.

NO DATABASE IS USED: the migration module is loaded from its file and its `op` is replaced with a recorder, so
upgrade()/downgrade() only record the SQL they would run. Runs with `pytest --noconftest`.
"""
from __future__ import annotations

import importlib.util
from types import SimpleNamespace

import pytest

from app.core.config import BACKEND_DIR

REVISION = "f9b2d6e4a8c3"
MIGRATION_FILE = next((BACKEND_DIR / "alembic" / "versions").glob(f"*-{REVISION}_worker_under_rls.py"))
OVERRIDE = "VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE"


def _load():
    spec = importlib.util.spec_from_file_location(f"migration_{REVISION}", MIGRATION_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    statements: list[str] = []
    bind = SimpleNamespace(execute=lambda clause, *a, **k: statements.append(str(clause)))
    module.op = SimpleNamespace(get_bind=lambda: bind)
    return module, statements


def test_d24_the_override_name_is_explicit():
    module, _ = _load()
    assert module.DOWNGRADE_OVERRIDE_ENV == OVERRIDE and module.revision == REVISION


@pytest.mark.parametrize("value", [None, "", "0", "true", "yes", "1 ", "TRUE"])
def test_d24_downgrade_refuses_by_default_before_any_statement(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(OVERRIDE, raising=False)
    else:
        monkeypatch.setenv(OVERRIDE, value)
    module, statements = _load()
    with pytest.raises(RuntimeError, match="D-24"):
        module.downgrade()
    assert statements == []                                   # nothing ran: no BYPASSRLS, no dropped policy


def test_d24_downgrade_runs_only_with_the_exact_override(monkeypatch):
    monkeypatch.setenv(OVERRIDE, "1")
    module, statements = _load()
    module.downgrade()
    assert statements[-1] == "ALTER ROLE vapt360_worker BYPASSRLS"
    assert len(statements) == 6


def test_d24_upgrade_is_unchanged_and_never_needs_the_override(monkeypatch):
    monkeypatch.delenv(OVERRIDE, raising=False)
    module, statements = _load()
    module.upgrade()
    assert statements[0] == "ALTER ROLE vapt360_worker NOBYPASSRLS"
    assert not any("BYPASSRLS" in s and "NOBYPASSRLS" not in s for s in statements)
    assert sum("CREATE POLICY" in s for s in statements) == 3
