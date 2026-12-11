"""RW-08: the production Argon2id policy is unchanged, and the low-memory test hasher is strictly opt-in
(database-free)."""
import pytest

from app.core import security


def test_production_policy_is_the_argon2_default():
    # The production module builds the hasher with the library defaults (checked on the source, so the result does not
    # depend on whether THIS test session opted into the low-memory hasher), and those defaults are 3 / 64 MiB / 4.
    import inspect
    import os

    from argon2 import PasswordHasher
    source = inspect.getsource(security)
    assert "_hasher = PasswordHasher()" in source and source.count("PasswordHasher(") == 1
    default = PasswordHasher()
    assert (default.time_cost, default.memory_cost, default.parallelism) == (3, 64 * 1024, 4)
    assert default.hash("Correct-Horse-Battery-9").startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    if os.environ.get("VAPT360_TEST_ARGON2_LOW_MEMORY") != "1":          # no opt-in: the live hasher IS production
        hasher = security._hasher
        assert (hasher.time_cost, hasher.memory_cost, hasher.parallelism) == (3, 64 * 1024, 4)


@pytest.fixture
def helper(monkeypatch):
    from tests.conftest import _maybe_use_low_memory_test_hasher

    monkeypatch.setattr(security, "_hasher", security._hasher)            # restored after the test
    return _maybe_use_low_memory_test_hasher


def test_the_test_hasher_is_off_by_default(helper, monkeypatch):
    monkeypatch.delenv("VAPT360_TEST_ARGON2_LOW_MEMORY", raising=False)
    before = security._hasher
    helper()
    assert security._hasher is before
    monkeypatch.setenv("VAPT360_TEST_ARGON2_LOW_MEMORY", "true")             # only the exact value "1" enables it
    helper()
    assert security._hasher is before


def test_the_opt_in_test_hasher_is_low_memory_argon2id_and_verifies_old_hashes(helper, monkeypatch):
    old_hash = security.hash_password("Correct-Horse-Battery-9")
    monkeypatch.setenv("VAPT360_TEST_ARGON2_LOW_MEMORY", "1")
    helper()
    new_hash = security.hash_password("Correct-Horse-Battery-9")
    assert new_hash.startswith("$argon2id$v=19$m=8192,t=1,p=1$")
    assert security.verify_password("Correct-Horse-Battery-9", new_hash)
    assert security.verify_password("Correct-Horse-Battery-9", old_hash)
    assert not security.verify_password("wrong", new_hash)
