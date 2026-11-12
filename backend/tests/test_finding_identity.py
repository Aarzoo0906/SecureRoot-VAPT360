"""Day 14 phase 1: central finding identity (location, fingerprint, correlation).

Pure functions; no database, no network.
"""
import uuid

import pytest

from app.models.enums import AssetType, Confidence, Severity
from app.scanners import identity
from app.scanners.api.nuclei_results import parse_nuclei_jsonl
from app.scanners.identity import (
    FINGERPRINT_VERSION,
    WEAKNESS_MAP,
    coarse_location,
    compute_correlation_key,
    compute_finding_fingerprint,
    identify,
    normalize_location,
    weakness_identity,
)
from app.scanners.schemas import NormalizedFinding
from app.scanners.web.zap_results import parse_zap_results

ASSET = uuid.uuid4()
OTHER_ASSET = uuid.uuid4()
JOB = uuid.uuid4()


def fp(**overrides) -> str:
    base = {"asset_id": ASSET, "scanner": "zap-baseline", "rule_id": "10020", "title": "Missing header",
            "location": "https://shop.example.com/login"}
    return compute_finding_fingerprint(**{**base, **overrides})


def finding(**overrides) -> NormalizedFinding:
    base = {"title": "Missing header", "severity": Severity.LOW, "asset_id": ASSET, "scanner": "zap-baseline",
            "scanner_finding_id": "10020", "location": "https://shop.example.com/login"}
    return NormalizedFinding(**{**base, **overrides})


# --------------------------------------------------------------------------
# Location normalisation: URLs
# --------------------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("https://shop.example.com/login", "https://shop.example.com/login"),
    ("HTTPS://Shop.Example.COM/login", "https://shop.example.com/login"),            # scheme and host case
    ("https://shop.example.com:443/login", "https://shop.example.com/login"),        # default port
    ("http://shop.example.com:80/login", "http://shop.example.com/login"),
    ("https://shop.example.com:8443/login", "https://shop.example.com:8443/login"),  # real port kept
    ("http://shop.example.com:443/login", "http://shop.example.com:443/login"),      # 443 is not http's default
    ("https://shop.example.com/login?next=/a&token=abc", "https://shop.example.com/login"),  # query removed
    ("https://shop.example.com/login#top", "https://shop.example.com/login"),        # fragment removed
    ("https://shop.example.com/login?", "https://shop.example.com/login"),
    ("https://shop.example.com", "https://shop.example.com/"),                       # empty path is root
    ("https://shop.example.com/", "https://shop.example.com/"),
    ("https://shop.example.com/login/", "https://shop.example.com/login"),           # trailing slash
    ("https://shop.example.com//a///b", "https://shop.example.com/a/b"),             # repeated slashes
    ("https://shop.example.com/a/./b/../c", "https://shop.example.com/a/c"),         # dot segments
    ("https://shop.example.com/../../etc", "https://shop.example.com/etc"),
    ("https://shop.example.com/Admin", "https://shop.example.com/Admin"),            # path case is significant
    ("https://user:pw@shop.example.com/login", "https://shop.example.com/login"),    # credentials never kept
    ("https://shop.example.com./login", "https://shop.example.com/login"),           # trailing dot in host
    ("  https://shop.example.com/login  ", "https://shop.example.com/login"),
    ("https://[2001:DB8::1]:443/x", "https://[2001:db8::1]/x"),
    ("https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443/x"),
])
def test_url_normalisation(raw, expected):
    assert normalize_location(raw) == expected
    assert normalize_location(expected) == expected  # idempotent


def test_query_strings_never_create_new_findings():
    variants = ["https://shop.example.com/search", "https://shop.example.com/search?q=a",
                "https://shop.example.com/search?q=b&page=2", "https://SHOP.example.com:443/search/?utm=x#r"]
    assert len({fp(location=v) for v in variants}) == 1
    assert fp(location="https://shop.example.com/search") != fp(location="https://shop.example.com/other")


def test_path_case_and_port_are_identity():
    assert fp(location="https://shop.example.com/Admin") != fp(location="https://shop.example.com/admin")
    assert fp(location="https://shop.example.com/a") != fp(location="https://shop.example.com:8443/a")
    assert fp(location="https://shop.example.com/a") != fp(location="http://shop.example.com/a")


# --------------------------------------------------------------------------
# Location normalisation: network and other
# --------------------------------------------------------------------------
@pytest.mark.parametrize("raw,asset_type,target,expected", [
    # Domain asset: the address DNS returned is replaced by the asset itself.
    ("203.0.113.7:23/tcp", AssetType.DOMAIN, "shop.example.com", "shop.example.com:23/tcp"),
    ("203.0.113.9:23/tcp", AssetType.DOMAIN, "Shop.Example.com", "shop.example.com:23/tcp"),
    ("203.0.113.7:23/tcp", AssetType.HOST, "db01.example.com", "db01.example.com:23/tcp"),
    ("203.0.113.7:23", AssetType.DOMAIN, "shop.example.com", "shop.example.com:23/tcp"),     # protocol defaults to tcp
    ("203.0.113.7:53/UDP", AssetType.DOMAIN, "shop.example.com", "shop.example.com:53/udp"),
    # IP asset: the address is the asset.
    ("203.0.113.7:21/tcp", AssetType.IP_ADDRESS, "203.0.113.7", "203.0.113.7:21/tcp"),
    # Range asset: each address is a different machine and is kept.
    ("10.0.0.5:23/tcp", AssetType.NETWORK_RANGE, "10.0.0.0/24", "10.0.0.5:23/tcp"),
    ("10.0.0.6:23/tcp", AssetType.NETWORK_RANGE, "10.0.0.0/24", "10.0.0.6:23/tcp"),
    # IPv6 is compressed and unbracketed.
    ("[2001:0DB8:0000::0001]:22/tcp", AssetType.NETWORK_RANGE, "2001:db8::/64", "2001:db8::1:22/tcp"),
    # No asset context: normalised, not anchored.
    ("203.0.113.7:23/TCP", None, None, "203.0.113.7:23/tcp"),
    ("Host.Example.COM:443", None, None, "host.example.com:443/tcp"),
])
def test_network_location_normalisation(raw, asset_type, target, expected):
    assert normalize_location(raw, asset_type=asset_type, asset_target=target) == expected


def test_domain_asset_survives_a_dns_change():
    ctx = {"asset_type": AssetType.DOMAIN, "asset_target": "shop.example.com", "scanner": "nmap-discovery",
           "rule_id": "exposed-tcp-23", "title": "Telnet service exposed"}
    monday = fp(location="203.0.113.7:23/tcp", **ctx)
    friday = fp(location="198.51.100.20:23/tcp", **ctx)
    assert monday == friday
    assert monday != fp(location="203.0.113.7:21/tcp", **{**ctx, "rule_id": "exposed-tcp-21"})


def test_range_asset_keeps_hosts_apart():
    ctx = {"asset_type": AssetType.NETWORK_RANGE, "asset_target": "10.0.0.0/24", "scanner": "nmap-discovery",
           "rule_id": "exposed-tcp-23", "title": "Telnet service exposed"}
    assert fp(location="10.0.0.5:23/tcp", **ctx) != fp(location="10.0.0.6:23/tcp", **ctx)


@pytest.mark.parametrize("raw,expected", [
    (None, ""), ("", ""), ("   ", ""),
    ("src/app/Config.java", "src/app/Config.java"),                       # file path: case kept
    ("arn:aws:s3:::Example-Bucket", "arn:aws:s3:::Example-Bucket"),       # resource id: untouched
    ("  some   free   text ", "some free text"),
    ("ftp://files.example.com/x", "ftp://files.example.com/x"),           # not http(s): left alone
    ("host:99999/tcp", "host:99999/tcp"),                                 # impossible port: not a network location
    ("https://exa mple.com/x", "https://exa mple.com/x"),
])
def test_other_locations(raw, expected):
    assert normalize_location(raw) == expected


def test_coarse_location():
    assert coarse_location("https://shop.example.com/a/b?x=1") == "https://shop.example.com"
    assert coarse_location("https://shop.example.com:8443/a") == "https://shop.example.com:8443"
    assert coarse_location("203.0.113.7:23/tcp", asset_type=AssetType.DOMAIN, asset_target="shop.example.com") == "shop.example.com:23"
    assert coarse_location("src/app/Config.java") == "" and coarse_location(None) == ""


# --------------------------------------------------------------------------
# Fingerprint
# --------------------------------------------------------------------------
def test_fingerprint_shape_and_stability():
    value = fp()
    assert len(value) == 64 and int(value, 16) >= 0 and value == fp()
    # Pinned: this exact value must not change unless FINGERPRINT_VERSION does.
    pinned = compute_finding_fingerprint(
        asset_id=uuid.UUID("11111111-2222-3333-4444-555555555555"), scanner="zap-baseline", rule_id="10020",
        title="ignored", location="https://shop.example.com/login", identity_extra="q")
    assert pinned == identity.hashlib.sha256("\x1f".join([
        "v2", "11111111-2222-3333-4444-555555555555", "zap-baseline", "rule:10020",
        "https://shop.example.com/login", "q"]).encode()).hexdigest()


def test_fingerprint_ignores_what_changes_between_runs():
    assert fp(title="Missing header") == fp(title="Renamed in a newer scanner release")   # rule id wins over title
    assert fp(scanner="ZAP-Baseline") == fp(scanner="zap-baseline")
    assert fp(rule_id="10020") == fp(rule_id=" 10020 ")
    a = finding(description="first run", severity=Severity.LOW, confidence=Confidence.TENTATIVE)
    b = finding(description="second run, reworded", severity=Severity.HIGH, confidence=Confidence.FIRM,
                references=["https://owasp.org/x"], remediation="changed")
    assert a.fingerprint == b.fingerprint


def test_fingerprint_components_are_all_significant():
    base = fp()
    assert base != fp(asset_id=OTHER_ASSET)                 # asset identity
    assert base != fp(scanner="nuclei-api")                 # scanner identity
    assert base != fp(rule_id="10021")                      # rule identity
    assert base != fp(location="https://shop.example.com/")
    assert base != fp(identity_extra="q")
    assert len({base, fp(asset_id=OTHER_ASSET), fp(scanner="nuclei-api"), fp(rule_id="10021"), fp(identity_extra="q")}) == 5


def test_title_is_used_only_without_a_rule_id():
    assert fp(rule_id=None, title="Open Port") == fp(rule_id=None, title="  open   PORT ")
    assert fp(rule_id=None, title="Open Port") != fp(rule_id=None, title="Closed Port")
    assert fp(rule_id="", title="Open Port") == fp(rule_id=None, title="Open Port")
    # A title can never impersonate a rule id.
    assert fp(rule_id=None, title="10020") != fp(rule_id="10020")
    with pytest.raises(ValueError):
        fp(rule_id=None, title="   ")
    with pytest.raises(ValueError):
        fp(scanner=" ")


def test_separator_prevents_boundary_collisions():
    assert fp(rule_id="ab", identity_extra="c") != fp(rule_id="a", identity_extra="bc")
    assert fp(scanner="zap", rule_id="baseline-1") != fp(scanner="zap-baseline", rule_id="1")


def test_parameter_sensitive_identity():
    # Same rule, same URL, different parameters: different findings.
    q, page = fp(identity_extra="q"), fp(identity_extra="page")
    assert q != page != fp(identity_extra=None)
    # Parameter names are case-sensitive; surrounding whitespace is not identity.
    assert fp(identity_extra="ID") != fp(identity_extra="id")
    assert fp(identity_extra=" q ") == q
    # ...and still independent of the query string that carried them.
    assert fp(identity_extra="q", location="https://shop.example.com/login?q=1") == q


def test_fingerprint_versioning():
    assert FINGERPRINT_VERSION == 2 and fp(version=2) == fp()
    for unsupported in (0, 1, 3, 99):
        with pytest.raises(ValueError, match="unsupported fingerprint version"):
            fp(version=unsupported)


def test_schema_uses_the_central_fingerprint():
    f = finding(identity_extra="q")
    assert f.fingerprint == fp(identity_extra="q")
    assert finding(identity_extra="  ").identity_extra is None
    assert finding(identity_extra=" a   b ").identity_extra == "a b"
    with pytest.raises(ValueError):
        finding(identity_extra="x" * 101)


def test_identify_applies_asset_context():
    nmap = finding(scanner="nmap-discovery", scanner_finding_id="exposed-tcp-23", title="Telnet service exposed",
                   location="203.0.113.7:23/tcp")
    result = identify(nmap, asset_type=AssetType.DOMAIN, asset_target="shop.example.com")
    assert result.fingerprint_version == 2 and result.normalized_location == "shop.example.com:23/tcp"
    assert result.correlation_key is None
    moved = finding(scanner="nmap-discovery", scanner_finding_id="exposed-tcp-23", title="Telnet service exposed",
                    location="198.51.100.20:23/tcp")
    assert identify(moved, asset_type=AssetType.DOMAIN, asset_target="shop.example.com").fingerprint == result.fingerprint
    # Without context the schema-level default differs by address; persistence always passes context.
    assert nmap.fingerprint != moved.fingerprint


# --------------------------------------------------------------------------
# Parsers populate identity_extra
# --------------------------------------------------------------------------
def zap_alert(**overrides) -> dict:
    alert = {"pluginId": "10020", "alert": "Missing Anti-clickjacking Header", "risk": "Medium", "confidence": "Medium",
             "url": "https://shop.example.com/login", "param": "", "cweid": "1021", "description": "d", "solution": "s"}
    alert.update(overrides)
    return alert


def parse_zap(*alerts):
    import json
    document = json.dumps({"target_origin": "https://shop.example.com", "alerts": list(alerts)})
    findings, _ = parse_zap_results(document, asset_id=ASSET, job_id=JOB, max_alerts=100)
    return findings


def test_zap_parameters_are_separate_findings():
    a, b, none = parse_zap(zap_alert(pluginId="40012", alert="XSS", param="q"),
                           zap_alert(pluginId="40012", alert="XSS", param="page"),
                           zap_alert(pluginId="40012", alert="XSS", param=""))
    assert (a.identity_extra, b.identity_extra, none.identity_extra) == ("q", "page", None)
    assert len({a.fingerprint, b.fingerprint, none.fingerprint}) == 3


def test_zap_same_alert_on_different_query_strings_is_one_identity():
    a, b = parse_zap(zap_alert(url="https://shop.example.com/search?q=1"),
                     zap_alert(url="https://shop.example.com/search?q=2"))
    assert a.location != b.location          # the reported URL is kept for display
    assert a.fingerprint == b.fingerprint    # identity ignores the query string


def nuclei_line(matcher, template="http-missing-security-headers", matched_at="https://shop.example.com/login") -> str:
    import json
    return json.dumps({"template-id": template, "matcher-name": matcher, "type": "http", "matched-at": matched_at,
                       "info": {"name": "HTTP Missing Security Headers", "severity": "info"}})


def parse_nuclei(*lines):
    findings, _ = parse_nuclei_jsonl("\n".join(lines), asset_id=ASSET, job_id=JOB,
                                     target_origin="https://shop.example.com", max_findings=100)
    return findings


def test_nuclei_matcher_is_identity_extra():
    xfo, csp = parse_nuclei(nuclei_line("X-Frame-Options"), nuclei_line("content-security-policy"))
    assert (xfo.identity_extra, csp.identity_extra) == ("x-frame-options", "content-security-policy")
    assert xfo.fingerprint != csp.fingerprint
    assert xfo.fingerprint == compute_finding_fingerprint(
        asset_id=ASSET, scanner="nuclei-api", rule_id="http-missing-security-headers", title="x",
        location="https://shop.example.com/login", identity_extra="x-frame-options")


def test_nmap_identity_is_unchanged_in_shape():
    """Nmap findings carry no identity_extra; rule id and location identify them."""
    a = finding(scanner="nmap-discovery", scanner_finding_id="exposed-tcp-23", location="10.0.0.5:23/tcp")
    b = finding(scanner="nmap-discovery", scanner_finding_id="exposed-tcp-23", location="10.0.0.5:23/tcp", title="other")
    c = finding(scanner="nmap-discovery", scanner_finding_id="exposed-tcp-21", location="10.0.0.5:21/tcp")
    assert a.identity_extra is None and a.fingerprint == b.fingerprint != c.fingerprint


# --------------------------------------------------------------------------
# Correlation: grouping, never deduplication
# --------------------------------------------------------------------------
def test_zap_and_nuclei_share_a_correlation_key_but_stay_separate():
    zap = parse_zap(zap_alert(url="https://shop.example.com/login?next=/"))[0]
    nuclei = parse_nuclei(nuclei_line("x-frame-options", matched_at="https://shop.example.com/"))[0]
    zap_id, nuclei_id = identify(zap), identify(nuclei)
    assert zap_id.correlation_key is not None
    assert zap_id.correlation_key == nuclei_id.correlation_key       # same weakness, same origin, same asset
    assert zap_id.fingerprint != nuclei_id.fingerprint               # still two findings


def test_correlation_is_scoped_to_asset_origin_and_weakness():
    def key(**overrides):
        base = {"asset_id": ASSET, "scanner": "zap-baseline", "rule_id": "10020", "location": "https://shop.example.com/a"}
        return compute_correlation_key(**{**base, **overrides})

    assert key() == key(location="https://shop.example.com/b?x=1")               # coarse: whole origin
    assert key() != key(asset_id=OTHER_ASSET)
    assert key() != key(location="https://other.example.com/a")
    assert key() != key(location="https://shop.example.com:8443/a")
    assert key() != key(rule_id="10021")                                         # different header
    assert len(key()) == 64


def test_unknown_rules_have_no_correlation_key():
    assert compute_correlation_key(asset_id=ASSET, scanner="zap-baseline", rule_id="99999", location="https://x.example.com/") is None
    assert compute_correlation_key(asset_id=ASSET, scanner="nuclei-api", rule_id="tech-detect", identity_extra="nginx",
                                   location="https://x.example.com/") is None
    assert compute_correlation_key(asset_id=ASSET, scanner="nuclei-api", rule_id="http-missing-security-headers",
                                   identity_extra="referrer-policy", location="https://x.example.com/") is None  # not mapped
    assert compute_correlation_key(asset_id=ASSET, scanner="nmap-discovery", rule_id="exposed-tcp-23", location="10.0.0.5:23/tcp") is None
    assert compute_correlation_key(asset_id=ASSET, scanner="unknown-tool", rule_id=None, location=None) is None


def test_cwe_alone_never_correlates():
    """Two unmapped rules with the same CWE on the same origin stay uncorrelated."""
    a = finding(scanner="zap-baseline", scanner_finding_id="90001", cwe_id="CWE-693", title="Some header issue")
    b = finding(scanner="nuclei-api", scanner_finding_id="some-template", cwe_id="CWE-693", title="Another header issue")
    assert identify(a).correlation_key is None and identify(b).correlation_key is None
    # CWE is not even an input of the function.
    import inspect
    assert "cwe" not in " ".join(inspect.signature(compute_correlation_key).parameters).lower()
    assert "cwe" not in " ".join(inspect.signature(weakness_identity).parameters).lower()
    # And a shared CWE does not make two *mapped* but different weaknesses equal.
    xfo = finding(scanner_finding_id="10020", cwe_id="CWE-693")
    csp = finding(scanner_finding_id="10038", cwe_id="CWE-693")
    assert identify(xfo).correlation_key != identify(csp).correlation_key


def test_cve_correlates_only_when_exactly_one():
    def key(scanner, rule, cves):
        return compute_correlation_key(asset_id=ASSET, scanner=scanner, rule_id=rule, cve_ids=cves,
                                       location="https://shop.example.com/x")

    one_a = key("nuclei-api", "CVE-2024-12345", ["CVE-2024-12345"])
    one_b = key("some-other-scanner", "plugin-77", ["cve-2024-12345"])
    assert one_a is not None and one_a == one_b                                   # scanner-independent
    assert key("nuclei-api", "t", ["CVE-2024-12345"]) != key("nuclei-api", "t", ["CVE-2024-99999"])
    assert key("nuclei-api", "t", ["CVE-2024-12345", "CVE-2024-99999"]) is None   # a list is not an identity
    assert key("nuclei-api", "t", ["CVE-2024-12345", "CVE-2024-12345"]) is None
    assert key("nuclei-api", "t", ["not-a-cve"]) is None
    assert key("nuclei-api", "t", []) is None


def test_weakness_map_is_reviewed_and_consistent():
    assert WEAKNESS_MAP, "mapping must not be empty"
    for (scanner, rule, extra), weakness in WEAKNESS_MAP.items():
        assert scanner == scanner.lower() and rule == rule.lower() and (extra is None or extra == extra.lower())
        assert weakness.startswith("missing-header:")
    # Every mapped weakness is reachable from at least two scanners, otherwise the entry groups nothing.
    by_weakness: dict[str, set[str]] = {}
    for (scanner, _, _), weakness in WEAKNESS_MAP.items():
        by_weakness.setdefault(weakness, set()).add(scanner)
    assert all(len(scanners) >= 2 for scanners in by_weakness.values()), by_weakness
    assert weakness_identity(scanner="ZAP-Baseline", rule_id=" 10020 ") == "missing-header:x-frame-options"
    assert weakness_identity(scanner="nuclei-api", rule_id="http-missing-security-headers") is None  # matcher required


# --------------------------------------------------------------------------
# Stored location safety (Day 14 fix 1)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("https://example.com/account?token=SECRET123#session", "https://example.com/account"),
    ("https://example.com/api/v1/users?api_key=AKIA-SECRET&page=2", "https://example.com/api/v1/users"),
    ("https://example.com/reset#access_token=SECRET-FRAGMENT", "https://example.com/reset"),
    ("https://admin:SuperSecret@example.com/admin/", "https://example.com/admin"),
    ("http://user:p%40ss@EXAMPLE.com:8080/x?y=1", "http://example.com:8080/x"),
    ("https://example.com/", "https://example.com/"),
    ("https://example.com/Account/Login", "https://example.com/Account/Login"),      # path case kept
    ("https://example.com:443/a//b/../c", "https://example.com/a/c"),
    ("ftp://user:pw@files.example.com:2121/pub/file.txt?x=1#frag", "ftp://files.example.com:2121/pub/file.txt"),
    ("ldap://[2001:db8::1]:389/dc=example", "ldap://[2001:db8::1]:389/dc=example"),
    ("https://user:pw@bad[host/x?token=1", "https://bad[host/x"),                     # unparseable netloc
    ("203.0.113.7:443/tcp", "203.0.113.7:443/tcp"),                                  # network location untouched
    ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config"),
    ("  pods/default/web  ", "pods/default/web"),
    ("", None),
    (None, None),
])
def test_safe_location_strips_only_what_may_carry_secrets(raw, expected):
    assert identity.safe_location(raw) == expected


def test_safe_location_matches_identity_for_http_urls():
    """The stored value and the identity value agree, so what the analyst
    sees is exactly what the finding is keyed on."""
    for raw in ("https://a.example.com/login?next=/x#top", "HTTPS://A.Example.com:443/Login/", "http://u:p@h.example.com/p?q"):
        assert identity.safe_location(raw) == identity.normalize_location(raw)
