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
