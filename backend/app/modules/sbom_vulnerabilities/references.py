"""Advisory reference links (Phase 2 completion, hardening 12.3).

Catalogue references are third-party URLs from imported advisory files. The server NEVER fetches them (no request
is made, so there is no SSRF path). This module only decides whether the UI may render a reference as a clickable
link: an https URL, without credentials, without an explicit non-default port, whose host is an IP-free DNS name on
the advisory allow-list below (or a subdomain of an entry marked with a leading dot). Everything else is still
returned, as plain text, flagged `trusted: false`. Changing the list is a code change (reviewed), not configuration.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

ALLOWED_HOSTS = frozenset({
    "nvd.nist.gov", "www.cve.org", "cve.org", "cve.mitre.org", "osv.dev", "github.com", "www.cisa.gov",
    "access.redhat.com", "bugzilla.redhat.com", "ubuntu.com", "security-tracker.debian.org", "rustsec.org",
    "pypi.org", "www.npmjs.com", "www.nuget.org", "rubygems.org", "packagist.org", "pkg.go.dev", "go.dev",
    "central.sonatype.com", "www.openwall.com", "lists.apache.org", "www.oracle.com", "msrc.microsoft.com",
})
ALLOWED_SUFFIXES = (".github.com", ".githubusercontent.com")      # e.g. gist.github.com, advisories on raw content
MAX_URL_LENGTH = 2048


def is_trusted(url: str | None) -> bool:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH or any(ord(c) < 0x21 for c in url):
        return False
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    if parts.scheme != "https" or parts.username is not None or parts.password is not None:
        return False
    if port not in (None, 443):
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return False                                    # IP literals are never trusted
    except ValueError:
        pass
    return host in ALLOWED_HOSTS or any(host.endswith(suffix) for suffix in ALLOWED_SUFFIXES)
