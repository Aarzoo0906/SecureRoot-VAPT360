"""Channel secrets (webhook URLs, Jira tokens).

Same rule as app/modules/container/credentials.py: a secret never enters the database, the API, an argv or a log.
A channel names a *secret reference*; the operator mounts the secret as a file in the OWNING organisation's
directory::

    <NOTIFICATION_SECRETS_DIR>/<organization UUID>/<ref>.json
    {"kind": "slack",     "url": "https://hooks.slack.com/services/..."}
    {"kind": "teams",     "url": "https://..."}
    {"kind": "zoho_cliq", "url": "https://cliq.zoho.com/api/v2/channelsbyname/<channel>/message?zapikey=..."}
    {"kind": "jira",      "site": "example.atlassian.net", "email": "...", "api_token": "..."}

The organisation directory comes from the channel row, never from a caller, so one organisation cannot name another
organisation's secret. The file's ``kind`` must equal the channel's kind, so a secret issued for one service is never
sent to another. The API can at most report whether a reference *exists*.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

SECRET_REF = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MAX_SECRET_FILE_BYTES = 8192
WEBHOOK_KINDS = ("slack", "teams", "zoho_cliq")
_SITE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,252}$")


class SecretUnavailable(Exception):
    """Fixed, secret-free reason (no path, no content)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ChannelSecret:
    kind: str
    url: str = field(default="", repr=False)
    site: str = field(default="", repr=False)
    email: str = field(default="", repr=False)
    api_token: str = field(default="", repr=False)

    def __repr__(self) -> str:          # never prints the values
        return f"ChannelSecret(kind={self.kind!r}, <redacted>)"


def _path(secrets_dir: str | None, organization_id: uuid.UUID | str | None, ref: str | None) -> Path:
    if not secrets_dir or not Path(secrets_dir).is_absolute():
        raise SecretUnavailable("notification_secrets_not_configured")
    try:
        org = organization_id if isinstance(organization_id, uuid.UUID) else uuid.UUID(str(organization_id or ""))
    except ValueError:
        raise SecretUnavailable("invalid_organization") from None
    if not SECRET_REF.match(ref or ""):
        raise SecretUnavailable("invalid_secret_ref")
    return Path(secrets_dir) / str(org) / f"{ref}.json"      # canonical UUID text and a checked name: no traversal


def secret_exists(secrets_dir: str | None, organization_id: uuid.UUID | str | None, ref: str | None) -> bool:
    try:
        return _path(secrets_dir, organization_id, ref).is_file()
    except (SecretUnavailable, OSError):
        return False


def _text(data: dict, key: str, limit: int = 2048) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise SecretUnavailable("secret_malformed")
    return value.strip()


def load_secret(secrets_dir: str | None, ref: str | None, *, organization_id: uuid.UUID | str | None, kind: str) -> ChannelSecret:
    path = _path(secrets_dir, organization_id, ref)
    try:
        if not path.is_file():
            raise SecretUnavailable("secret_not_found")
        if path.stat().st_size > MAX_SECRET_FILE_BYTES:
            raise SecretUnavailable("secret_malformed")
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        raise SecretUnavailable("secret_unreadable") from None
    except ValueError:
        raise SecretUnavailable("secret_malformed") from None
    if not isinstance(data, dict):
        raise SecretUnavailable("secret_malformed")
    if data.get("kind") != kind:
        raise SecretUnavailable("secret_kind_mismatch")
    if kind in WEBHOOK_KINDS:
        return ChannelSecret(kind=kind, url=_text(data, "url"))
    if kind == "jira":
        site = _text(data, "site", 253).lower()
        if not _SITE.match(site):
            raise SecretUnavailable("secret_malformed")
        return ChannelSecret(kind=kind, site=site, email=_text(data, "email", 255), api_token=_text(data, "api_token", 512))
    raise SecretUnavailable("secret_kind_mismatch")
