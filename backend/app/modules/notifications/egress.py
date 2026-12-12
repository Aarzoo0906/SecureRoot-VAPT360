"""Destination policy for webhook and Jira calls.

* Operator allowlist (NOTIFICATION_ALLOWED_HOSTS): an exact host or a ".suffix". Empty means nothing is allowed.
* https only, default port only, no credentials in the URL.
* Every address the host resolves to must pass app.core.netpolicy.address_allowed (no loopback, link-local,
  metadata or private space), so an allowed name cannot be pointed at an internal service.

Errors are fixed codes; a URL is never put in an exception, a log or an audit event (webhook URLs are secrets).
"""
from __future__ import annotations

import socket
from collections.abc import Callable
from urllib.parse import urlsplit

from app.core.netpolicy import address_allowed

Resolver = Callable[[str], list[str]]


class EgressRefused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def parse_allowed_hosts(value: str | None) -> tuple[str, ...]:
    return tuple(sorted({item.strip().lower() for item in (value or "").split(",") if item.strip()}))


def host_allowed(host: str, allowed: tuple[str, ...]) -> bool:
    host = host.lower().rstrip(".")
    for entry in allowed:
        if entry.startswith("."):
            if host.endswith(entry) and len(host) > len(entry):
                return True
        elif host == entry:
            return True
    return False


def system_resolver(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})
    except OSError:
        raise EgressRefused("dns_failed") from None


def check_url(url: str, allowed: tuple[str, ...], resolver: Resolver = system_resolver) -> str:
    """Returns the host when the URL may be called; raises EgressRefused otherwise."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise EgressRefused("destination_invalid") from None
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host or parts.username is not None or parts.password is not None:
        raise EgressRefused("destination_invalid")
    if port not in (None, 443):
        raise EgressRefused("destination_invalid")
    if not host_allowed(host, allowed):
        raise EgressRefused("destination_not_allowed")
    addresses = resolver(host)
    if not addresses:
        raise EgressRefused("dns_failed")
    try:
        if not all(address_allowed(a) for a in addresses):
            raise EgressRefused("destination_address_refused")
    except ValueError:
        raise EgressRefused("dns_failed") from None
    return host
