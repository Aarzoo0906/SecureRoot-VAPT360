"""Private-registry credentials (Phase 3).

Credentials never enter the database, the API, a scan profile, an argv, an
environment variable or a log. An organisation's registry record names a
*credential reference* (``credential_ref``, e.g. ``ghcr-acme``); the operator
mounts the secret as a file ``<CONTAINER_REGISTRY_SECRETS_DIR>/<ref>.json``
into the worker only (a Docker secret or read-only bind mount), containing::

    {"username": "...", "password": "..."}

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
from dataclasses import dataclass, field
from pathlib import Path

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


def _secret_path(secrets_dir: str | None, ref: str) -> Path:
    if not secrets_dir:
        raise CredentialUnavailable("registry_secrets_not_configured")
    if not CREDENTIAL_REF.match(ref or ""):
        raise CredentialUnavailable("invalid_credential_ref")
    base = Path(secrets_dir)
    if not base.is_absolute():
        raise CredentialUnavailable("registry_secrets_not_configured")
    return base / f"{ref}.json"


def load_credentials(secrets_dir: str | None, ref: str) -> RegistryCredentials:
    path = _secret_path(secrets_dir, ref)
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
    return RegistryCredentials(username, password)


def credential_present(secrets_dir: str | None, ref: str) -> bool:
    """Existence only, for the registry admin view; never opens the file."""
    try:
        path = _secret_path(secrets_dir, ref)
        return stat.S_ISREG(os.lstat(path).st_mode)
    except (CredentialUnavailable, OSError):
        return False
