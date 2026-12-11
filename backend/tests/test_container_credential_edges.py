"""SEC-1 edge cases of the registry credential loader not covered elsewhere (added 2026-12-09).

Database-free and network-free: run with --noconftest. Only synthetic secret material is written, under
pytest's tmp_path. These tests pin existing behaviour; they do not change it.
"""

from __future__ import annotations

import builtins
import json
import uuid

import pytest

from app.modules.container import credentials as cred_module
from app.modules.container.credentials import (
    MAX_SECRET_FILE_BYTES,
    CredentialUnavailable,
    credential_present,
    load_credentials,
)

ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
SECRET = "edge-s3cr3t-value"


def _write(base, body: bytes, ref="reg"):
    directory = base / str(ORG)
    directory.mkdir(exist_ok=True)
    path = directory / f"{ref}.json"
    path.write_bytes(body)
    return path


def _valid_body(**extra) -> bytes:
    return json.dumps({"username": "bot", "password": SECRET, "registry": "ghcr.io", **extra}).encode()


def _load(base, ref="reg"):
    return load_credentials(str(base), ref, organization_id=ORG, registry="ghcr.io")


def _refusal(base, ref="reg") -> CredentialUnavailable:
    with pytest.raises(CredentialUnavailable) as err:
        _load(base, ref)
    return err.value


def test_a_valid_file_at_the_size_limit_is_still_read(tmp_path):
    body = _valid_body()
    padded = body[:-1] + b" " * (MAX_SECRET_FILE_BYTES - len(body)) + b"}"
    assert len(padded) == MAX_SECRET_FILE_BYTES
    _write(tmp_path, padded)
    assert _load(tmp_path).password == SECRET


def test_an_oversized_secret_file_is_refused_without_reading_it(tmp_path, monkeypatch):
    body = _valid_body()
    _write(tmp_path, body[:-1] + b" " * (MAX_SECRET_FILE_BYTES + 1 - len(body)) + b"}")
    opened = []
    real_open = builtins.open
    monkeypatch.setattr(cred_module, "open", lambda *a, **k: opened.append(a[0]) or real_open(*a, **k),
                        raising=False)
    assert _refusal(tmp_path).code == "credential_unreadable"
    assert opened == []


def test_a_directory_named_like_the_secret_is_refused(tmp_path):
    (tmp_path / str(ORG) / "reg.json").mkdir(parents=True)
    assert _refusal(tmp_path).code == "credential_unreadable"
    assert credential_present(str(tmp_path), "reg", organization_id=ORG) is False


def test_an_organisation_path_that_is_a_file_is_refused(tmp_path):
    (tmp_path / str(ORG)).write_text("not a directory")
    assert _refusal(tmp_path).code in {"credential_unreadable", "credential_not_found"}
    assert credential_present(str(tmp_path), "reg", organization_id=ORG) is False


def test_an_os_error_while_reading_becomes_a_fixed_code(tmp_path, monkeypatch):
    path = _write(tmp_path, _valid_body())
    real_open = builtins.open

    def failing_open(file, *args, **kwargs):
        if str(file) == str(path):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(cred_module, "open", failing_open, raising=False)
    err = _refusal(tmp_path)
    assert err.code == "credential_unreadable"
    assert err.__cause__ is None and err.__suppress_context__ is True


def test_non_utf8_content_is_refused(tmp_path):
    _write(tmp_path, b"\xff\xfe\x00{")
    assert _refusal(tmp_path).code == "credential_unreadable"


@pytest.mark.parametrize("body", [
    b'{"username": "bot", "password": "edge-s3cr3t-value", "registry": "ghcr.io"',   # truncated JSON
    b'["bot", "edge-s3cr3t-value"]',                                                 # wrong shape
    json.dumps({"username": "b:ot", "password": SECRET, "registry": "ghcr.io"}).encode(),
    json.dumps({"username": "bot", "password": SECRET + "\n", "registry": "ghcr.io"}).encode(),
])
def test_refusals_never_carry_the_path_or_the_secret(tmp_path, body):
    path = _write(tmp_path, body)
    err = _refusal(tmp_path)
    text = f"{err!s} {err!r} {err.args!r}"
    assert SECRET not in text and str(path) not in text and str(ORG) not in text
    assert err.__cause__ is None


def test_a_registry_mismatch_refusal_names_neither_registry_nor_secret(tmp_path):
    _write(tmp_path, _valid_body())
    with pytest.raises(CredentialUnavailable) as err:
        load_credentials(str(tmp_path), "reg", organization_id=ORG, registry="registry.example.com")
    text = f"{err.value!s} {err.value!r}"
    assert err.value.code == "credential_registry_mismatch"
    assert "ghcr.io" not in text and "registry.example.com" not in text and SECRET not in text


def test_the_loader_reads_at_most_one_byte_past_the_limit(tmp_path, monkeypatch):
    path = _write(tmp_path, _valid_body())
    sizes = []
    real_open = builtins.open

    class Recorder:
        def __init__(self, fh):
            self._fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()

        def read(self, n=-1):
            sizes.append(n)
            return self._fh.read(n)

    def recording_open(file, *args, **kwargs):
        fh = real_open(file, *args, **kwargs)
        return Recorder(fh) if str(file) == str(path) else fh

    monkeypatch.setattr(cred_module, "open", recording_open, raising=False)
    assert _load(tmp_path).password == SECRET
    assert sizes == [MAX_SECRET_FILE_BYTES + 1]
