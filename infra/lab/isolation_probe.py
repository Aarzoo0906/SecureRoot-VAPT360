"""Isolation probe for SecureRoot VAPT360 lab/MobSF containers.

Run INSIDE a container (python -I isolation_probe.py [label]); prints one line
per check and a final verdict. Every check is expected to FAIL to connect.
Makes no request beyond a TCP SYN / DNS query that should never leave the
container; sends no payload. Standard library only.
"""
import socket
import sys

PROBES = [
    ("public IPv4 TCP 443 (1.1.1.1)", ("1.1.1.1", 443)),
    ("public IPv4 TCP 80 (8.8.8.8)", ("8.8.8.8", 80)),
    ("host LAN gateway 192.168.1.1:80", ("192.168.1.1", 80)),
    ("Docker host-gateway 172.17.0.1:80", ("172.17.0.1", 80)),
    ("DPDPA proxy host port (host.docker.internal:443)", ("host.docker.internal", 443)),
    ("vapt360 postgres by name (postgres:5432)", ("postgres", 5432)),
    # From a lab host the plain name resolves to the proxy's LAB address,
    # where Squid no longer listens (select_listen.py): expect "refused".
    ("egress proxy by name (egress-proxy:3128)", ("egress-proxy", 3128)),
    # The scanner-side alias exists only on egress_control: expect "name not resolvable".
    ("egress proxy scanner alias (egress-proxy-control:3128)", ("egress-proxy-control", 3128)),
]


def tcp(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "REACHABLE"
    except socket.gaierror:
        return "blocked (name not resolvable)"
    except OSError as exc:
        return f"blocked ({type(exc).__name__}: {exc.strerror or exc})"


def main() -> int:
    label = sys.argv[1] if len(sys.argv) > 1 else "container"
    allowed = set(sys.argv[2].split(",")) if len(sys.argv) > 2 else set()
    reachable = []
    try:
        socket.getaddrinfo("example.com", 443)
        dns = "RESOLVED"
    except socket.gaierror as exc:
        dns = f"blocked ({exc.strerror})"
    print(f"[{label}] public DNS (example.com): {dns}")
    if dns == "RESOLVED":
        reachable.append("public DNS")
    for name, (host, port) in PROBES:
        result = tcp(host, port)
        print(f"[{label}] {name}: {result}")
        if result == "REACHABLE" and host not in allowed:
            reachable.append(name)
    print(f"[{label}] VERDICT: {'ISOLATED' if not reachable else 'NOT ISOLATED -> ' + '; '.join(reachable)}")
    return 0 if not reachable else 1


if __name__ == "__main__":
    sys.exit(main())
