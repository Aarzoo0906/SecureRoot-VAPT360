"""Post-activation check of the egress proxy wiring (SecureRoot VAPT360).

Run ONLY after the restricted-listener proxy is active (recovery runbook,
docs/infrastructure-recovery-20261119.md §11). Read-only except for probe
traffic: `docker inspect`, and `docker exec` of small standard-library
snippets inside VAPT360 containers (worker, lab-web). Sends no scan: one
policy-probe GET through the proxy to the lab target and one to the cloud
metadata address (which the proxy must refuse).

    backend\\venv\\Scripts\\python.exe -I infra\\offline-refresh\\verify_proxy_wiring.py

Checks (exit 0 only if all pass):
1. proxy container healthy; its egress_control address A is known;
2. worker resolves `egress-proxy-control` to exactly {A} (network-scoped alias,
   independent of Docker's multi-network ordering for the plain name);
3. worker -> proxy via the alias: lab URL 200, metadata URL 403;
4. lab-web cannot resolve `egress-proxy-control`;
5. lab-web -> `egress-proxy:3128` (the proxy's lab address) is refused at TCP.
"""
from __future__ import annotations

import subprocess
import sys

PROXY, WORKER, LAB = "vapt360-egress-proxy", "vapt360-worker", "vapt360-lab-web"
ALIAS = "egress-proxy-control"
LAB_URL = "http://10.250.250.10/"
METADATA_URL = "http://169.254.169.254/latest/meta-data/"


def sh(args: list[str], stdin: str | None = None, timeout: int = 60) -> str:
    r = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
    return (r.stdout or "").strip()


def py_in(container: str, code: str) -> str:
    return sh(["docker", "exec", "-i", container, "python", "-I", "-"], stdin=code)


RESOLVE = f"""
import socket
try:
    print(",".join(sorted({{a[4][0] for a in socket.getaddrinfo("{ALIAS}", 3128, socket.AF_INET)}})))
except socket.gaierror:
    print("UNRESOLVABLE")
"""
THROUGH = """
import http.client, sys
for url in sys.argv[1:] or %r:
    try:
        c = http.client.HTTPConnection(%r, 3128, timeout=8); c.request("GET", url); print(c.getresponse().status)
    except OSError as e:
        print("ERR", type(e).__name__)
""" % ([LAB_URL, METADATA_URL], ALIAS)
LAB_TCP = """
import socket
try:
    socket.create_connection(("egress-proxy", 3128), timeout=4).close(); print("REACHABLE")
except OSError as e:
    print("BLOCKED", type(e).__name__)
"""


def main() -> int:
    results: list[tuple[str, bool, str]] = []
    health = sh(["docker", "inspect", "-f", "{{.State.Health.Status}}", PROXY])
    addr = sh(["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "vapt360_egress_control").IPAddress}}', PROXY])
    results.append(("proxy healthy", health == "healthy", health))
    results.append(("proxy egress_control address known", bool(addr), addr))
    resolved = py_in(WORKER, RESOLVE)
    results.append((f"worker resolves {ALIAS} to exactly the egress_control address", resolved == addr, resolved))
    lines = py_in(WORKER, THROUGH).splitlines()
    results.append(("worker -> proxy -> lab target: 200", lines[:1] == ["200"], " ".join(lines[:1])))
    results.append(("worker -> proxy -> metadata address: 403", lines[1:2] == ["403"], " ".join(lines[1:2])))
    lab_resolve = py_in(LAB, RESOLVE)
    results.append((f"lab-web cannot resolve {ALIAS}", lab_resolve == "UNRESOLVABLE", lab_resolve))
    lab_tcp = py_in(LAB, LAB_TCP)
    results.append(("lab-web -> egress-proxy:3128 refused", lab_tcp.startswith("BLOCKED"), lab_tcp))
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  [{detail}]")
    ok = all(r[1] for r in results)
    print("VERDICT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
