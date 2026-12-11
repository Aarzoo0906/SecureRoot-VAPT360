"""Phase 2 (container registry management, 2026-12-10): credential regressions and the registry detail helpers.

Database-free (run with --noconftest). The registry is the in-process fake from test_container_registry_client
behind httpx.MockTransport; nothing leaves the process. These prove refusal codes and redaction in code only; they are
NOT evidence of a real private registry, which needs a controlled registry and a pull-only credential.
"""
from __future__ import annotations

import base64
import uuid
from types import SimpleNamespace

import pytest

from app.modules.container.credentials import CredentialUnavailable, RegistryCredentials, load_credentials
from app.modules.container.reference import parse_reference
from app.modules.container.registry_client import RegistryError
from app.modules.container import service
from tests.test_container_registry_client import FakeRegistry, _client

SECRET_PASSWORD = "pw-that-must-never-appear"
ORG_A = uuid.UUID("aaaaaaaa-0000-4000-8000-000000000001")
ORG_B = uuid.UUID("bbbbbbbb-0000-4000-8000-000000000002")


def _assert_redacted(err: BaseException) -> None:
    text = f"{err!s} {err!r} {getattr(err, 'detail', '')}"
    assert SECRET_PASSWORD not in text
    assert base64.b64encode(f"bot:{SECRET_PASSWORD}".encode()).decode() not in text
    assert "Basic " not in text and "Bearer " not in text


# ---------------------------------------------------------------- invalid or expired credentials

def test_an_invalid_or_expired_credential_on_a_token_service_is_authentication_failed(tmp_path):
    reg = FakeRegistry(auth="bearer", realm="https://ghcr.io/token")   # the token service accepts only bot:pw
    with pytest.raises(RegistryError) as err:
        _client(reg, creds=RegistryCredentials("bot", SECRET_PASSWORD)).pull(
            parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == "authentication_failed"
    _assert_redacted(err.value)
    assert not (tmp_path / "l").exists() or not any((tmp_path / "l").rglob("*.tar*"))


def test_an_invalid_basic_credential_is_refused_with_a_fixed_code_and_never_echoed(tmp_path):
    reg = FakeRegistry(auth="basic")                                    # accepts only bot:pw
    with pytest.raises(RegistryError) as err:
        _client(reg, creds=RegistryCredentials("bot", SECRET_PASSWORD)).pull(
            parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code in {"authentication_failed", "access_denied"}
    _assert_redacted(err.value)


def test_credentials_are_never_sent_to_a_host_other_than_the_registry_or_its_token_service(tmp_path):
    reg = FakeRegistry(auth="bearer", realm="https://evil.example.com/token")
    with pytest.raises(RegistryError) as err:
        _client(reg, creds=RegistryCredentials("bot", SECRET_PASSWORD)).pull(
            parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == "destination_refused"
    assert all(r.url.host == "ghcr.io" for r in reg.requests)
    assert all("authorization" not in r.headers for r in reg.requests)


def test_credential_repr_is_redacted():
    creds = RegistryCredentials("bot", SECRET_PASSWORD)
    assert SECRET_PASSWORD not in repr(creds) and "bot" not in repr(creds)


# ---------------------------------------------------------------- missing secret, cross-organisation, wrong host

def _write_secret(base, org, name, registry, password=SECRET_PASSWORD):
    d = base / str(org)
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.json").write_text(f'{{"registry": "{registry}", "username": "bot", "password": "{password}"}}', encoding="utf-8")


def _load(base, org, name, registry):
    return load_credentials(str(base), name, organization_id=org, registry=registry)


def test_a_missing_secret_is_a_fixed_refusal_naming_neither_path_nor_value(tmp_path):
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, ORG_A, "ghcr-acme", "ghcr.io")
    assert str(tmp_path) not in str(err.value) and "ghcr-acme" not in str(err.value)


def test_another_organisations_secret_is_never_resolved(tmp_path):
    _write_secret(tmp_path, ORG_B, "ghcr-acme", "ghcr.io")
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, ORG_A, "ghcr-acme", "ghcr.io")
    _assert_redacted(err.value)


def test_a_secret_bound_to_another_host_is_refused(tmp_path):
    _write_secret(tmp_path, ORG_A, "ghcr-acme", "ghcr.io")
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, ORG_A, "ghcr-acme", "quay.io")
    assert str(err.value) == "credential_registry_mismatch"
    _assert_redacted(err.value)


# ---------------------------------------------------------------- registry detail helpers

@pytest.mark.parametrize("enabled,allowed,expected", [
    (True, {"ghcr.io"}, "ok"),
    (True, set(), "not_allowed_by_operator"),
    (False, {"ghcr.io"}, "disabled"),
    (False, set(), "disabled"),
])
def test_effective_status_disabled_wins_over_the_operator_allowlist(enabled, allowed, expected):
    row = SimpleNamespace(is_enabled=enabled, host="ghcr.io")
    assert service.registry_effective_status(row, frozenset(allowed)) == expected


@pytest.mark.parametrize("target,host", [
    ("alpine:3.20", "docker.io"),
    ("docker.io/library/alpine:3.20", "docker.io"),
    ("ghcr.io/org/app:1.0", "ghcr.io"),
    ("registry.example.com:5000/app:1", "registry.example.com:5000"),
    ("not a reference", None),
])
def test_images_are_attributed_to_registries_with_the_worker_parser(target, host):
    assert service._host_of(target) == host


@pytest.mark.parametrize("status,failed", [("failed", True), ("completed", False), ("queued", False),
                                           ("running", False), ("cancelled", False)])
def test_only_failed_jobs_count_as_the_latest_failure(status, failed):
    assert service._is_failure(SimpleNamespace(status=SimpleNamespace(value=status), outcome=None)) is failed


def test_registry_detail_never_exposes_credential_material():
    fields = set(service.s.RegistryDetail.model_fields) | set(service.s.RegistryActivityJob.model_fields)
    assert not {"password", "username", "token", "secret", "secret_path", "auth_header"} & fields
