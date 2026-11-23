"""Address-based scope exclusions (Day 2 security improvement).

Rule: an active exclusion that covers an IP address or CIDR range blocks the
assessment of ANY target whose address overlaps it, whichever asset that
target belongs to. Exclusions always win. Matching by asset id (the original
rule) is unchanged; this module adds the address dimension.

Two layers:

* static (`evaluate_asset`, no DNS): IP literals, CIDR ranges and URLs whose
  host is an IP literal are compared with the excluded networks. Used by scan
  creation, reruns, status/scope views and the worker's re-check, because they
  all call `scope_service.evaluate_asset`.
* resolved (worker, immediately before execution): a host name is resolved
  ONLY when the project has address exclusions; every answer must be outside
  them, and an unresolvable name fails closed. The validated addresses are
  handed to the Nmap adapter, which scans exactly those (no second lookup).

A broad included range that overlaps an exclusion is refused as a whole; it is
never silently narrowed.

Excluded assets contribute networks only when their own target is an IP,
a CIDR range or an IP-literal URL. An excluded *domain* is matched by asset id
only (resolving excluded names would add DNS traffic on every evaluation).
"""
from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.authorization import Authorization
from app.models.enums import AssetType, AuthorizationStatus, ScopeDecision
from app.models.scope import ScopeEntry

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str], list[str]]

URL_TYPES = (AssetType.WEB_APPLICATION, AssetType.API)
NAME_TYPES = (AssetType.DOMAIN, AssetType.HOST)
MAX_RESOLVED_ADDRESSES = 8


@dataclass(frozen=True)
class ExcludedNetwork:
    network: Network
    authorization_id: uuid.UUID
    authorization_reference: str


def _host_network(host: str) -> Network | None:
    """IP literal (optionally [bracketed]) -> /32 or /128; anything else None."""
    try:
        ip = ipaddress.ip_address(host.strip().strip("[]"))
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    ip = mapped if mapped is not None else ip
    return ipaddress.ip_network(ip)


def _url_host(target: str) -> str | None:
    try:
        return urlsplit(target.strip()).hostname
    except ValueError:
        return None


def static_networks(asset_type: AssetType, target: str) -> list[Network]:
    """Networks a target covers without any DNS lookup."""
    value = (target or "").strip()
    if asset_type is AssetType.NETWORK_RANGE:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return []
        return [net]
    if asset_type in (AssetType.IP_ADDRESS, *NAME_TYPES):
        net = _host_network(value)
        return [net] if net is not None else []
    if asset_type in URL_TYPES:
        host = _url_host(value)
        net = _host_network(host) if host else None
        return [net] if net is not None else []
    return []   # mobile application, cloud account, ...: no network target


def hostname(asset_type: AssetType, target: str) -> str | None:
    """The DNS name a target depends on, or None for IP-literal / non-network targets."""
    value = (target or "").strip()
    if asset_type in NAME_TYPES:
        return None if _host_network(value) is not None else value.rstrip(".").lower() or None
    if asset_type in URL_TYPES:
        host = _url_host(value)
        if host and _host_network(host) is None:
            return host.rstrip(".").lower()
    return None


def _overlap(a: Network, b: Network) -> bool:
    return a.version == b.version and a.overlaps(b)


def excluded_networks(db: Session, project_id: uuid.UUID, *, skip_asset_id: uuid.UUID | None = None) -> list[ExcludedNetwork]:
    """Networks of every EXCLUDED scope entry in the project, from authorizations
    that are not revoked (the same semantics as the asset-id exclusion: a
    revoked authorization's exclusion no longer applies)."""
    rows = db.execute(
        select(Asset.id, Asset.asset_type, Asset.target, Authorization.id, Authorization.reference)
        .join(ScopeEntry, ScopeEntry.asset_id == Asset.id)
        .join(Authorization, Authorization.id == ScopeEntry.authorization_id)
        .where(
            Authorization.project_id == project_id,
            ScopeEntry.decision == ScopeDecision.EXCLUDED,
            Authorization.status != AuthorizationStatus.REVOKED,
        )
        .order_by(Authorization.valid_from, Authorization.created_at)
    ).all()
    found: list[ExcludedNetwork] = []
    for asset_id, asset_type, target, auth_id, reference in rows:
        if asset_id == skip_asset_id:
            continue
        for net in static_networks(asset_type, target):
            found.append(ExcludedNetwork(net, auth_id, reference))
    return found


def first_overlap(networks: Iterable[Network], exclusions: Iterable[ExcludedNetwork]) -> ExcludedNetwork | None:
    exclusions = list(exclusions)
    for net in networks:
        for ex in exclusions:
            if _overlap(net, ex.network):
                return ex
    return None


def system_resolver(host: str) -> list[str]:
    """The platform's single scanner resolver (shared with the Nmap adapter, so
    tests and the worker resolve through the same function)."""
    from app.scanners.network import nmap

    return nmap.system_resolver(host)


def resolve_checked(host: str, exclusions: list[ExcludedNetwork], resolver: Resolver | None = None) -> tuple[list[str], ExcludedNetwork | None]:
    """Resolve `host` once. Returns (addresses, overlapping exclusion or None).
    Raises LookupError when nothing usable comes back (caller fails closed)."""
    try:
        answers = (resolver or system_resolver)(host)
    except (OSError, UnicodeError):
        answers = []
    addresses: list[str] = []
    for raw in dict.fromkeys(answers):
        net = _host_network(str(raw))
        if net is not None:
            addresses.append(str(net.network_address))
    if not addresses:
        raise LookupError(host)
    nets = [ipaddress.ip_network(a) for a in addresses]
    return addresses[:MAX_RESOLVED_ADDRESSES], first_overlap(nets, exclusions)
