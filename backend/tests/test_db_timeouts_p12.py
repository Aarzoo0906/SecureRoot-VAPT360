"""P1-2 (2026-12-11), DB-free: server-side timeouts are sent on every connection."""
from types import SimpleNamespace

from app.db.session import connection_options, engine


def test_options_contain_each_nonzero_timeout():
    s = SimpleNamespace(db_statement_timeout_ms=120000, db_lock_timeout_ms=30000,
                        db_idle_in_transaction_timeout_ms=300000)
    assert connection_options(s) == ("-c statement_timeout=120000 -c lock_timeout=30000 "
                                      "-c idle_in_transaction_session_timeout=300000")


def test_zero_disables_a_timeout():
    s = SimpleNamespace(db_statement_timeout_ms=0, db_lock_timeout_ms=0, db_idle_in_transaction_timeout_ms=5)
    assert connection_options(s) == "-c idle_in_transaction_session_timeout=5"


def test_engine_uses_a_short_pool_timeout():
    assert engine.pool._timeout <= 10
