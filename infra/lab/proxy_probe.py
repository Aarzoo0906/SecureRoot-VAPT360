"""Egress-proxy policy probe (SecureRoot VAPT360 lab). Standard library only.

    python -I proxy_probe.py <proxy_host> <url> [<url> ...]

Sends one plain HTTP GET per URL *through the proxy* and prints the status.
Only private / lab URLs are ever passed in by the operator; this script never
contacts a public destination itself.
"""
import http.client
import sys
from urllib.parse import urlsplit


def through_proxy(proxy: str, url: str) -> str:
    try:
        conn = http.client.HTTPConnection(proxy, 3128, timeout=8)
        conn.request("GET", url, headers={"Host": urlsplit(url).netloc})
        r = conn.getresponse()
        return f"{r.status} {r.reason}"
    except OSError as exc:
        return f"connection failed ({type(exc).__name__})"


if __name__ == "__main__":
    proxy = sys.argv[1]
    for url in sys.argv[2:]:
        print(f"via {proxy}: GET {url} -> {through_proxy(proxy, url)}")
