"""Scanner destination policy for direct-connection scanners (Nmap).

Pure standard library and import-free of the app, so both the settings
validator and the adapters can use it.

Rules
-----
* Never: unspecified, loopback, link-local (incl. cloud metadata
  169.254.169.254), multicast, broadcast. No configuration can allow these.
* Allowed: globally routable unicast addresses.
* Everything else (RFC 1918, CGNAT, documentation, benchmarking, ULA, ...)
  only inside an explicitly configured lab network (SCANNER_LAB_NETWORKS).
  The default is empty, so the platform's own Docker networks (172.16/12)
  can never be scanned by accident.
* A network range is allowed only if *every* address in it is allowed:
  entirely global with no special-purpose overlap, or entirely inside one
  lab network.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

NEVER: tuple[Network, ...] = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fe80::/10", "ff00::/8",
))

# IANA special-purpose (not globally routable) space; allowed only as lab.
SPECIAL: tuple[Network, ...] = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
    "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7",
)) + NEVER

MIN_LAB_PREFIX = {4: 8, 6: 32}


def parse_lab_networks(value: str | None) -> tuple[Network, ...]:
    """'10.20.0.0/24, fd00:1::/64' -> networks. Raises ValueError for an
    invalid entry, a forbidden range, or one broader than /8 (IPv6 /32)."""
    nets: list[Network] = []
    for raw in (value or "").split(","):
        item = raw.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise ValueError(f"SCANNER_LAB_NETWORKS entry '{item}' is not a network address/prefix: {exc}") from None
        if net.prefixlen < MIN_LAB_PREFIX[net.version]:
            raise ValueError(f"SCANNER_LAB_NETWORKS entry '{item}' is broader than /{MIN_LAB_PREFIX[net.version]}")
        if any(net.overlaps(n) for n in NEVER if n.version == net.version):
            raise ValueError(f"SCANNER_LAB_NETWORKS entry '{item}' overlaps loopback, link-local, multicast or unspecified space")
        nets.append(net)
    return tuple(nets)


def _unmap(ip: Address) -> Address:
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def address_allowed(ip: Address | str, lab: Iterable[Network] = ()) -> bool:
    ip = _unmap(ipaddress.ip_address(ip) if isinstance(ip, str) else ip)
    if any(ip in n for n in NEVER if n.version == ip.version):
        return False
    if not any(ip in n for n in SPECIAL if n.version == ip.version):
        return True
    return any(ip in n for n in lab if n.version == ip.version)


def network_allowed(net: Network | str, lab: Iterable[Network] = ()) -> bool:
    net = ipaddress.ip_network(net, strict=True) if isinstance(net, str) else net
    if any(net.overlaps(n) for n in NEVER if n.version == net.version):
        return False
    if any(net.subnet_of(n) for n in lab if n.version == net.version):
        return True
    return not any(net.overlaps(n) for n in SPECIAL if n.version == net.version)
