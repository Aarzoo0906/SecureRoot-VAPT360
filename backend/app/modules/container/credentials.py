"""Private-registry credentials (Phase 3).

Credentials never enter the database, the API, a scan profile, an argv, an
environment variable or a log. An organisation's registry record names a
*credential reference* (``credential_ref``, e.g. ``ghcr-acme``); the operator
mounts the secret into the worker only (a Docker secret or read-only bind
mount) as a file in the OWNING organisation's directory::

    <CONTAINER_REGISTRY_SECRETS_DIR>/<organization UUID>/<ref>.json
    {"registry": "ghcr.io", "username": "...", "password": "..."}

SEC-1 (2026-12-09): the organisation directory comes from the worker's own
database lookup of the image's registry record, never from a caller, so one
organisation cannot name another organisation's secret; and the secret is
bound to the registry host it was issued for (``registry``, compared after
normalisation), so it is never sent to a different registry. A secret without
``registry`` is refused.

``password`` may be a personal access token. The file is read by the worker
immediately before the pull, used for the registry's own token endpoint and
the registry host only, and dropped when the pull ends. The API side can at
most report whether a reference *exists* (never its contents).
"""
from __future__ import annotations

import json
import os
import re
import stat
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from app.modules.container.reference import InvalidReference, normalise_registry

CREDENTIAL_REF = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MAX_SECRET_FILE_BYTES = 8192


class CredentialUnavailable(Exception):
    """Fixed, secret-free reason (no path, no content)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class RegistryCredentials:
    username: str = field(repr=False)
    password: str = field(repr=False)

    def __repr__(self) -> str:          # never prints the values
        return "RegistryCredentials(<redacted>)"


def _organization_dir(secrets_dir: str | None, organization_id: uuid.UUID | str | None) -> Path:
    if not secrets_dir:
        raise CredentialUnavailable("registry_secrets_not_configured")
    base = Path(secrets_dir)
    if not base.is_absolute():
        raise CredentialUnavailable("registry_secrets_not_configured")
    try:
        org = organization_id if isinstance(organization_id, uuid.UUID) else uuid.UUID(str(organization_id or ""))
    except ValueError:
        raise CredentialUnavailable("invalid_organization") from None
    return base / str(org)          # canonical UUID text: no separators, no "..", no other organisation's name


def _secret_path(secrets_dir: str | None, organization_id: uuid.UUID | str | None, ref: str) -> Path:
    org_dir = _organization_dir(secrets_dir, organization_id)
    if not CREDENTIAL_REF.match(ref or ""):
        raise CredentialUnavailable("invalid_credential_ref")
    return org_dir / f"{ref}.json"


def load_credentials(secrets_dir: str | None, ref: str, *, organization_id: uuid.UUID | str | None,
                     registry: str) -> RegistryCredentials:
    """The credential named ``ref`` of ``organization_id``, only if it was issued for ``registry``.

    ``organization_id`` must come from trusted server-side state (the worker's registry-record lookup), never from
    a request. Every refusal is a fixed, secret-free code.
    """
    path = _secret_path(secrets_dir, organization_id, ref)
    try:
        wanted_registry = normalise_registry(registry or "")
    except InvalidReference:
        raise CredentialUnavailable("credential_registry_mismatch") from None
    try:
        org_info = os.lstat(path.parent)
    except OSError:
        raise CredentialUnavailable("credential_not_found") from None
    if not stat.S_ISDIR(org_info.st_mode):       # a symlinked organisation directory could point at another tenant's
        raise CredentialUnavailable("credential_unreadable")
    try:
        info = os.lstat(path)
    except OSError:
        raise CredentialUnavailable("credential_not_found") from None
    # A regular file directly inside the directory (Docker secrets are regular files); no symlink can redirect
    # the read to another file.
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SECRET_FILE_BYTES:
        raise CredentialUnavailable("credential_unreadable")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_SECRET_FILE_BYTES + 1)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise CredentialUnavailable("credential_unreadable") from None
    if not isinstance(data, dict):
        raise CredentialUnavailable("credential_unreadable")
    username, password = data.get("username"), data.get("password")
    if not (isinstance(username, str) and isinstance(password, str) and 0 < len(username) <= 256 and 0 < len(password) <= 4096):
        raise CredentialUnavailable("credential_unreadable")
    if any(c in username for c in ":\r\n") or any(c in password for c in "\r\n"):
        raise CredentialUnavailable("credential_unreadable")
    bound = data.get("registry")
    if bound is None:
        raise CredentialUnavailable("credential_registry_missing")
    try:
        bound_registry = normalise_registry(bound) if isinstance(bound, str) and 0 < len(bound) <= 255 else None
    except InvalidReference:
        bound_registry = None
    if bound_registry is None:
        raise CredentialUnavailable("credential_unreadable")
    if bound_registry != wanted_registry:
        raise CredentialUnavailable("credential_registry_mismatch")
    return RegistryCredentials(username, password)


def credential_present(secrets_dir: str | None, ref: str, *, organization_id: uuid.UUID | str | None) -> bool:
    """Existence only, in the organisation's own directory, for the registry admin view; never opens the file."""
    try:
        path = _secret_path(secrets_dir, organization_id, ref)
        return stat.S_ISDIR(os.lstat(path.parent).st_mode) and stat.S_ISREG(os.lstat(path).st_mode)
    except (CredentialUnavailable, OSError):
        return False
