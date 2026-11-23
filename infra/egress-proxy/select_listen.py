"""Choose the address Squid listens on (runs at container start, before Squid).

Squid must accept connections only from the scanner side (the internal
`egress_control` network) plus loopback for the health check, never on its
`scanner_lab` address (lab hosts are deliberately vulnerable) or on the
`scanner_egress` address (the network with a route out).

Docker assigns addresses dynamically, so the choice is made at runtime from
the container's own interfaces:

* drop loopback;
* drop every address inside LAB_SUBNET (default 10.250.250.0/24);
* drop interfaces that carry the default route (scanner_egress is the only
  non-internal network the proxy joins, so it is the only one with a gateway).

Exactly one IPv4 address must remain. Zero or several -> exit 1 and Squid is
not started (fail closed: no scanner traffic rather than a wrong listener).

Writes `http_port <addr>:3128` and `http_port 127.0.0.1:3128` to OUTPUT, which
squid.conf includes. Standard library only; no network traffic.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
import sys
from pathlib import Path

SIOCGIFADDR = 0x8915
PORT = int(os.environ.get("SQUID_PORT", "3128"))
LAB_SUBNET = ipaddress.ip_network(os.environ.get("LAB_SUBNET", "10.250.250.0/24"))
OUTPUT = Path(os.environ.get("SQUID_LISTEN_FILE", "/run/vapt360-squid/listen.conf"))


def interface_addresses() -> dict[str, str]:
    """IPv4 address per interface (one per interface, as Docker assigns)."""
    import fcntl                               # Linux only (the proxy container)

    out: dict[str, str] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for name in sorted(os.listdir("/sys/class/net")):
            try:
                packed = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, struct.pack("256s", name.encode()[:15]))
            except OSError:
                continue                       # no IPv4 address on this interface
            out[name] = socket.inet_ntoa(packed[20:24])
    finally:
        sock.close()
    return out


def default_route_interfaces(route_table: str) -> set[str]:
    """Interfaces with a 0.0.0.0/0 route, from /proc/net/route text."""
    found: set[str] = set()
    for line in route_table.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 8 and fields[1] == "00000000" and fields[7] == "00000000":
            found.add(fields[0])
    return found


def choose(addresses: dict[str, str], default_ifaces: set[str], lab: ipaddress.IPv4Network = LAB_SUBNET) -> str:
    candidates = []
    for iface, addr in addresses.items():
        ip = ipaddress.ip_address(addr)
        if ip.is_loopback or ip in lab or iface in default_ifaces:
            continue
        candidates.append(addr)
    if len(candidates) != 1:
        raise SystemExit(f"select_listen: expected exactly one egress-control address, found {len(candidates)}; "
                         "refusing to start Squid")
    return candidates[0]


def render(address: str, port: int = PORT) -> str:
    return f"http_port {address}:{port}\nhttp_port 127.0.0.1:{port}\n"


def main() -> None:
    address = choose(interface_addresses(), default_route_interfaces(Path("/proc/net/route").read_text()))
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(render(address))
    print(f"select_listen: squid will listen on {address}:{PORT} and 127.0.0.1:{PORT}", file=sys.stderr)


if __name__ == "__main__":
    main()
