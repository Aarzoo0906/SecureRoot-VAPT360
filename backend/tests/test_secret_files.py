"""Scanner API keys from mounted secret files (Day 2 recovery: ZAP key exposure).

The worker reads ZAP_API_KEY / MOBSF_API_KEY from files named by
ZAP_API_KEY_FILE / MOBSF_API_KEY_FILE, so the keys never sit in the container
environment (`docker inspect`) or in a process command line. Plain variables
keep working (backward compatible) and take precedence. Values are synthetic.
"""
import pytest
from pydantic import ValidationError

from app.core.config import Settings

BASE = {"database_url": "postgresql+psycopg://u:p@127.0.0.1:1/none"}
ZAP_KEY = "z" * 8 + "0123456789abcdef0123456789abcdef"
MOBSF_KEY = "m" * 8 + "fedcba9876543210fedcba9876543210"


def make(**kw) -> Settings:
    return Settings(_env_file=None, **BASE, **kw)


def test_keys_load_from_files_without_trailing_newline(tmp_path):
    (tmp_path / "zap").write_text(ZAP_KEY + "\n", encoding="ascii")
    (tmp_path / "mobsf").write_text(MOBSF_KEY, encoding="ascii")
    s = make(zap_api_key_file=str(tmp_path / "zap"), mobsf_api_key_file=str(tmp_path / "mobsf"))
    assert s.zap_api_key == ZAP_KEY and s.mobsf_api_key == MOBSF_KEY


def test_plain_variable_takes_precedence(tmp_path):
    (tmp_path / "zap").write_text("x" * 64, encoding="ascii")
    s = make(zap_api_key=ZAP_KEY, zap_api_key_file=str(tmp_path / "zap"))
    assert s.zap_api_key == ZAP_KEY


def test_missing_or_empty_file_fails_closed_without_leaking(tmp_path):
    with pytest.raises(ValidationError) as exc:
        make(zap_api_key_file=str(tmp_path / "absent"))
    assert "ZAP_API_KEY_FILE" in str(exc.value)
    (tmp_path / "empty").write_text("", encoding="ascii")
    with pytest.raises(ValidationError):
        make(mobsf_api_key_file=str(tmp_path / "empty"))


def test_file_key_still_passes_strength_validation(tmp_path):
    (tmp_path / "weak").write_text("short", encoding="ascii")
    with pytest.raises(ValidationError) as exc:
        make(zap_api_key_file=str(tmp_path / "weak"))
    assert "short" not in str(exc.value)   # the value itself is never echoed


def test_keys_are_hidden_from_repr_and_dumps(tmp_path):
    (tmp_path / "zap").write_text(ZAP_KEY, encoding="ascii")
    s = make(zap_api_key_file=str(tmp_path / "zap"))
    assert ZAP_KEY not in repr(s) and ZAP_KEY not in s.model_dump_json()


def test_unset_means_adapter_unavailable_not_error():
    s = make()
    assert s.zap_api_key is None and s.mobsf_api_key is None
