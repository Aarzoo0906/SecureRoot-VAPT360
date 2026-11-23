"""Decide whether a database URL may be used by the test suite.

Pure function so it can be unit-tested without a connection. The suite
refuses to run against anything that is not unmistakably a test database:
the development database must never receive test writes, even though every
test runs in a rolled-back transaction (one wrong `commit()` on a raw
connection would be enough).
"""
from __future__ import annotations

from urllib.parse import urlsplit

TEST_NAME_MARKERS = ("_test", "test_", "-test", "test-")


class UnsafeTestDatabase(RuntimeError):
    pass


def describe_url(url: str) -> str:
    """Host, port and database name only — never credentials."""
    parts = urlsplit(url)
    host = parts.hostname or "?"
    port = f":{parts.port}" if parts.port else ""
    return f"{host}{port}{parts.path or '/?'}"


def assert_safe_test_database(test_url: str | None, dev_url: str | None) -> str:
    """Return `test_url` if it is safe to use, else raise with a helpful message.

    Rules:
    1. TEST_DATABASE_URL must be set — there is no fallback to DATABASE_URL.
    2. The database name must contain a 'test' marker (e.g. vapt360_test).
    3. It must not be the same database as DATABASE_URL.
    """
    if not test_url:
        raise UnsafeTestDatabase(
            "TEST_DATABASE_URL is not set. The test suite refuses to fall back to "
            "DATABASE_URL (the development database). Create an isolated database "
            "such as 'vapt360_test' and export TEST_DATABASE_URL before running pytest."
        )
    test_parts = urlsplit(test_url)
    name = (test_parts.path or "").lstrip("/").lower()
    if not name or not any(marker in name for marker in TEST_NAME_MARKERS):
        raise UnsafeTestDatabase(
            f"TEST_DATABASE_URL points at '{describe_url(test_url)}', whose database name does not "
            "look like a test database (expected a name containing 'test', e.g. vapt360_test). Refusing."
        )
    if dev_url:
        dev_parts = urlsplit(dev_url)
        same_db = (dev_parts.path or "") == (test_parts.path or "")
        same_server = (dev_parts.hostname, dev_parts.port) == (test_parts.hostname, test_parts.port)
        if same_db and same_server:
            raise UnsafeTestDatabase(
                f"TEST_DATABASE_URL and DATABASE_URL both point at '{describe_url(test_url)}'. "
                "Tests must use a separate database. Refusing."
            )
    return test_url


# The opt-in migration round trip runs in its own throwaway database, created
# and dropped by the test, never in the shared test database (repeated
# downgrade/upgrade cycles leave dropped columns behind, and PostgreSQL counts
# them toward its 1600-column limit) and never in the development database.
DISPOSABLE_MIGRATION_DB_PREFIX = "vapt360_test_migration_"


def assert_disposable_migration_database(name: str, test_url: str | None, dev_url: str | None) -> str:
    """Return `name` if it is safe to create, migrate and drop, else raise.

    Rules:
    1. It must start with DISPOSABLE_MIGRATION_DB_PREFIX and have a suffix.
    2. It must be neither the shared test database nor the development database.
    3. TEST_DATABASE_URL itself must pass `assert_safe_test_database`, since the
       disposable database is created on that server.
    """
    assert_safe_test_database(test_url, dev_url)
    lowered = (name or "").lower()
    if not lowered.startswith(DISPOSABLE_MIGRATION_DB_PREFIX) or len(lowered) <= len(DISPOSABLE_MIGRATION_DB_PREFIX):
        raise UnsafeTestDatabase(
            f"Disposable migration database '{name}' must start with '{DISPOSABLE_MIGRATION_DB_PREFIX}'. Refusing."
        )
    if not lowered.replace("_", "").isalnum():
        raise UnsafeTestDatabase(f"Disposable migration database '{name}' contains unexpected characters. Refusing.")
    for label, url in (("TEST_DATABASE_URL", test_url), ("DATABASE_URL", dev_url)):
        other = (urlsplit(url).path or "").lstrip("/").lower() if url else ""
        if other and other == lowered:
            raise UnsafeTestDatabase(f"Disposable migration database '{name}' is the {label} database. Refusing.")
    return name
