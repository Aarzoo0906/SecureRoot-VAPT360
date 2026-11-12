"""Central finding identity: location normalisation, fingerprint, correlation.

Two different questions, two different keys:

* **Fingerprint** = "is this the same finding I already have?" One scanner,
  one rule, one place, one asset. Unique per asset in the database; a repeat
  scan updates the existing row instead of inserting another.
* **Correlation key** = "do these separate findings describe the same
  underlying weakness?" Grouping only. Findings from different scanners keep
  their own rows; a wrong mapping is a display issue, never data loss.

Adapters do not compute either. They report what they saw (`scanner`,
`scanner_finding_id`, `location`, `identity_extra`); this module turns that
into identity, so every scanner means the same thing by "same place".
"""
from __future__ import annotations

import hashlib
import ipaddress
import posixpath
import re
import uuid
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from app.models.enums import AssetType

# Bump when the recipe below changes. Stored next to every fingerprint so
# rows written by an older recipe can be recognised and recomputed.
FINGERPRINT_VERSION = 2
SUPPORTED_FINGERPRINT_VERSIONS = frozenset({2})
CORRELATION_VERSION = 1

_SEP = "\x1f"  # unit separator: cannot appear in any component, so no ("ab","c") / ("a","bc") collisions
_DEFAULT_PORTS = {"http": 80, "https": 443}
_NETWORK = re.compile(r"^(?P<host>\[[0-9A-Fa-f:.]+\]|[^\s:/\[\]]+):(?P<port>\d{1,5})(?:/(?P<proto>[A-Za-z]{2,10}))?$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Asset types that stand for exactly one endpoint. For these the host part of
# a network location is the asset itself, whatever address DNS returned today.
_SINGLE_HOST_ASSETS = frozenset({AssetType.DOMAIN, AssetType.HOST, AssetType.IP_ADDRESS})


def _clean(value: str | None) -> str:
    return " ".join((value or "").split())


def _url_parts(value: str) -> tuple[str, str] | None:
    """(origin, path) for an http(s) URL, or None when it is not one."""
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    host = parts.hostname.lower().rstrip(".")
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    origin = f"{scheme}://{host}" if port in (None, _DEFAULT_PORTS[scheme]) else f"{scheme}://{host}:{port}"
    # Path: resolve "." and "..", collapse repeated slashes, no trailing slash
    # except for the root. Case is kept: URL paths are case-sensitive.
    path = posixpath.normpath("/" + parts.path.lstrip("/")) if parts.path else "/"
    if path.startswith("//"):
        path = path[1:]
    return origin, path


def _asset_host(asset_target: str | None) -> str | None:
    """Canonical host label for a single-endpoint asset target."""
    target = _clean(asset_target).lower()
    if not target:
        return None
    if "://" in target:
        parsed = _url_parts(target)
        return urlsplit(parsed[0]).hostname if parsed else None
    return target.strip("[]").rstrip(".")


def _network_parts(value: str, asset_type: AssetType | None, asset_target: str | None) -> tuple[str, int, str] | None:
    """(host, port, protocol) for `host:port[/proto]`, or None."""
    match = _NETWORK.match(value)
    if match is None:
        return None
    port = int(match["port"])
    if not 0 < port <= 65535:
        return None
    host = match["host"].strip("[]").lower().rstrip(".")
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    if asset_type in _SINGLE_HOST_ASSETS:
        # A domain asset resolved to 203.0.113.7 today and 203.0.113.9
        # tomorrow is still the same asset. Anchor to the asset, not the IP.
        host = _asset_host(asset_target) or host
    return host, port, (match["proto"] or "tcp").lower()


def normalize_location(location: str | None, *, asset_type: AssetType | None = None,
                       asset_target: str | None = None) -> str:
    """Canonical form of where a finding was observed.

    * http(s) URL: lowercase scheme and host, default port removed, path
      normalised, **query string and fragment removed**, credentials removed.
    * `host:port[/proto]`: lowercase, protocol defaults to tcp; for domain,
      host and IP assets the host part becomes the asset's own target so a
      DNS change does not create a new finding. Hosts inside a network-range
      asset keep their address: they are different machines.
    * anything else (file path, resource id): whitespace-trimmed, case kept.

    Without asset context the function still normalises, it just cannot
    anchor network locations.
    """
    value = _clean(location)
    if not value:
        return ""
    if "://" in value:
        parsed = _url_parts(value)
        if parsed is not None:
            return parsed[0] + parsed[1]
        return value
    network = _network_parts(value, asset_type, asset_target)
    if network is not None:
        host, port, proto = network
        return f"{host}:{port}/{proto}"
    return value


def safe_location(location: str | None) -> str | None:
    """What may be *stored and shown* as a finding's location.

    Identity (`normalize_location`) already ignores query strings, fragments
    and credentials; this is the matching rule for the persisted value, so a
    target that puts a session token or API key in a URL can never land it
    in `findings.location`, in API responses or in search results.

    * http(s) URL: `scheme://host[:port]/path` exactly as `normalize_location`
      builds it (lowercase scheme and host, default port dropped, path kept).
    * other URL (`scheme://...`): userinfo, query and fragment removed; the
      scheme, host, port and path are kept as written.
    * anything else (`host:port/proto`, file path, resource id): unchanged
      apart from whitespace. Such values never carry URL credentials.

    Returns None for an empty location.
    """
    value = _clean(location)
    if not value:
        return None
    if "://" not in value:
        return value
    parsed = _url_parts(value)
    if parsed is not None:
        return parsed[0] + parsed[1]
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        # Unparseable netloc (bad port, stray brackets): keep only what is
        # left of the first query/fragment marker and drop any userinfo.
        scheme, _, rest = value.partition("://")
        rest = rest.split("?", 1)[0].split("#", 1)[0]
        netloc, slash, path = rest.partition("/")
        return f"{scheme}://{netloc.rpartition('@')[2]}{slash}{path}"
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port is not None else host
    return f"{parts.scheme}://{netloc}{parts.path}"


def coarse_location(location: str | None, *, asset_type: AssetType | None = None,
                    asset_target: str | None = None) -> str:
    """Granularity used for correlation: the origin of a URL, `host:port` of a
    network location, otherwise empty (asset-wide)."""
    value = _clean(location)
    if "://" in value:
        parsed = _url_parts(value)
        return parsed[0] if parsed else ""
    network = _network_parts(value, asset_type, asset_target) if value else None
    if network is not None:
        return f"{network[0]}:{network[1]}"
    return ""


def compute_finding_fingerprint(
    *,
    asset_id: uuid.UUID,
    scanner: str,
    rule_id: str | None,
    title: str,
    location: str | None,
    identity_extra: str | None = None,
    asset_type: AssetType | None = None,
    asset_target: str | None = None,
    version: int = FINGERPRINT_VERSION,
) -> str:
    """Version-2 fingerprint: SHA-256 over

        version | asset id | scanner | rule identity | normalised location | identity_extra

    * `rule_id` is the scanner's own id for the check (ZAP plugin id, Nuclei
      template id, Nmap rule id). Without one the lowercased title is used,
      marked so a title can never equal a real rule id.
    * `identity_extra` separates findings that share rule and place but are
      different problems: the ZAP parameter, the Nuclei matcher. Case is kept
      (parameter names are case-sensitive).

    Not included, on purpose: severity, description, timestamps, IP
    addresses, query strings, scanner version, evidence. They change between
    runs without the finding being a different finding.
    """
    if version not in SUPPORTED_FINGERPRINT_VERSIONS:
        raise ValueError(f"unsupported fingerprint version {version}")
    scanner_key = _clean(scanner).lower()
    if not scanner_key:
        raise ValueError("scanner is required for a fingerprint")
    rule = _clean(rule_id)
    rule_key = f"rule:{rule.lower()}" if rule else f"title:{_clean(title).lower()}"
    if rule_key == "title:":
        raise ValueError("a rule id or a title is required for a fingerprint")
    key = _SEP.join([
        f"v{version}",
        str(asset_id),
        scanner_key,
        rule_key,
        normalize_location(location, asset_type=asset_type, asset_target=asset_target),
        _clean(identity_extra),
    ])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Correlation
# --------------------------------------------------------------------------
# Reviewed mappings from (scanner, rule id, identity_extra) to a weakness
# identity. `None` as identity_extra means "any". Add an entry only after
# reading what both rules actually test; a CWE in common is not enough
# (CWE-693 covers every missing header, CWE-319 every plaintext service).
#
# ZAP ids are passive-scan rule ids; Nuclei entries are matcher names inside
# the vendored http-missing-security-headers template.
WEAKNESS_MAP: dict[tuple[str, str, str | None], str] = {
    ("zap-baseline", "10020", None): "missing-header:x-frame-options",
    ("zap-baseline", "10021", None): "missing-header:x-content-type-options",
    ("zap-baseline", "10035", None): "missing-header:strict-transport-security",
    ("zap-baseline", "10038", None): "missing-header:content-security-policy",
    ("zap-baseline", "10063", None): "missing-header:permissions-policy",
    ("nuclei-api", "http-missing-security-headers", "x-frame-options"): "missing-header:x-frame-options",
    ("nuclei-api", "http-missing-security-headers", "x-content-type-options"): "missing-header:x-content-type-options",
    ("nuclei-api", "http-missing-security-headers", "strict-transport-security"): "missing-header:strict-transport-security",
    ("nuclei-api", "http-missing-security-headers", "content-security-policy"): "missing-header:content-security-policy",
    ("nuclei-api", "http-missing-security-headers", "permissions-policy"): "missing-header:permissions-policy",
}


def weakness_identity(*, scanner: str, rule_id: str | None, identity_extra: str | None = None,
                      cve_ids: list[str] | tuple[str, ...] = ()) -> str | None:
    """The scanner-independent name of the weakness, or None when unknown.

    Exactly one well-formed CVE id is an identity. Several CVE ids are a list
    of candidates, not an identity, so they are ignored. Otherwise only an
    explicit entry in WEAKNESS_MAP counts. CWE is never consulted."""
    cves = {c.strip().upper() for c in cve_ids if c and _CVE.match(c.strip().upper())}
    if len(cves) == 1 and len(cve_ids) == 1:
        return f"cve:{next(iter(cves)).lower()}"
    scanner_key, rule = _clean(scanner).lower(), _clean(rule_id).lower()
    if not rule:
        return None
    extra = _clean(identity_extra).lower() or None
    return WEAKNESS_MAP.get((scanner_key, rule, extra)) or WEAKNESS_MAP.get((scanner_key, rule, None))


def compute_correlation_key(
    *,
    asset_id: uuid.UUID,
    scanner: str,
    rule_id: str | None,
    location: str | None,
    identity_extra: str | None = None,
    cve_ids: list[str] | tuple[str, ...] = (),
    asset_type: AssetType | None = None,
    asset_target: str | None = None,
) -> str | None:
    """Grouping key shared by findings that describe the same weakness on the
    same asset at the same coarse location, whichever scanner reported them.
    None when the weakness is not positively identified.

    The scanner is deliberately *not* part of the key."""
    weakness = weakness_identity(scanner=scanner, rule_id=rule_id, identity_extra=identity_extra, cve_ids=cve_ids)
    if weakness is None:
        return None
    key = _SEP.join([
        f"c{CORRELATION_VERSION}",
        str(asset_id),
        coarse_location(location, asset_type=asset_type, asset_target=asset_target),
        weakness,
    ])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class FindingIdentity(NamedTuple):
    fingerprint: str
    fingerprint_version: int
    correlation_key: str | None
    normalized_location: str


def identify(finding: Any, *, asset_type: AssetType | None = None, asset_target: str | None = None) -> FindingIdentity:
    """Identity of a NormalizedFinding with full asset context. This is the
    single entry point persistence uses; the asset type and target come from
    the database row, never from scanner output."""
    context = {"asset_type": asset_type, "asset_target": asset_target}
    return FindingIdentity(
        fingerprint=compute_finding_fingerprint(
            asset_id=finding.asset_id, scanner=finding.scanner, rule_id=finding.scanner_finding_id,
            title=finding.title, location=finding.location, identity_extra=finding.identity_extra, **context,
        ),
        fingerprint_version=FINGERPRINT_VERSION,
        correlation_key=compute_correlation_key(
            asset_id=finding.asset_id, scanner=finding.scanner, rule_id=finding.scanner_finding_id,
            location=finding.location, identity_extra=finding.identity_extra, cve_ids=finding.cve_ids, **context,
        ),
        normalized_location=normalize_location(finding.location, **context),
    )
