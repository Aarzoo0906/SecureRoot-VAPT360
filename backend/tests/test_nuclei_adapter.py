"""Day 13: Nuclei configuration, template allowlist, argv, JSONL parser,
adapter, registry and worker integration.

No real binary, process or network: `FakeRunner` stands in for ProcessRunner
and Popen is patched to fail if anything tries to start a process.
"""
import hashlib
import json
import pathlib
import subprocess
import uuid

import pytest
from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.enums import AssetType, ScanModule, ScanStatus, ScopeDecision, Severity
from app.models.finding import Finding
from app.models.scan_profile import ScanProfile
from app.scanners import ExecutionStatus, registry
from app.scanners.api import nuclei_results
from app.scanners.api.nuclei import (
    DISABLED_TEMPLATE_SETS,
    FORBIDDEN_FLAGS,
    NUCLEI_MAX_RUNTIME_SECONDS,
    TEMPLATE_ALLOWLIST,
    NucleiAdapter,
    NucleiScanConfig,
    approved_target_url,
    build_arguments,
    template_paths,
    validate_nuclei_config,
)
from app.scanners.api.nuclei_results import normalise_location, parse_nuclei_jsonl
from app.scanners.identity import compute_finding_fingerprint
from app.scanners.errors import InvalidConfiguration, OutputParsingFailure, UnsupportedTarget
from app.scanners.schemas import Confidence, ScanTarget
from app.schemas.scan_job import ScanJobCreate
from app.schemas.scope import ScopeEntryCreate
from app.services import scan_job_service, scope_service
from app.workers.execution import ExecutionLimits, ExecutionPolicyError, ProcessResult

TEMPLATES = "/opt/nuclei-templates"
PROXY = "http://egress-proxy:3128"
JOB = uuid.uuid4()
ASSET = uuid.uuid4()
PROJECT = uuid.uuid4()
ORIGIN = "https://api.example.com"
SEEDED = {"max_duration_minutes": 60, "mode": "passive", "spec_source": "asset_attribute", "max_requests_per_second": 5}
VENDORED = pathlib.Path(__file__).resolve().parents[1] / "scanner-templates" / "nuclei"


def target(value="https://api.example.com/v1", asset_type=AssetType.API) -> ScanTarget:
    return ScanTarget(asset_id=ASSET, project_id=PROJECT, asset_type=asset_type, target=value)


def record(template_id="http-missing-security-headers", matcher="x-frame-options", matched_at="https://api.example.com/v1",
           severity="info", **extra) -> dict:
    rec = {
        "template-id": template_id,
        "info": {"name": "HTTP Missing Security Headers", "severity": severity, "description": "A header is missing.",
                 "reference": ["https://owasp.org/www-project-secure-headers/"], "tags": ["misconfig"]},
        "type": "http", "host": "api.example.com", "matched-at": matched_at, "ip": "93.184.216.34",
        "timestamp": "2026-11-05T10:00:00Z",
        # Fields the parser must never copy into a finding:
        "request": "GET /v1 HTTP/1.1\r\nAuthorization: Bearer SECRET-REQUEST-TOKEN\r\n",
        "response": "HTTP/1.1 200 OK\r\nSet-Cookie: session=SECRET-RESPONSE-COOKIE\r\n",
        "curl-command": "curl -H 'Authorization: Bearer SECRET-CURL-TOKEN' https://api.example.com/v1",
        "extracted-results": ["SECRET-EXTRACTED-VALUE"],
    }
    if matcher:
        rec["matcher-name"] = matcher
    rec.update(extra)
    return rec


def jsonl(*records) -> str:
    return "\n".join(r if isinstance(r, str) else json.dumps(r) for r in records) + "\n"


def parse(content, max_findings=100, origin=ORIGIN, truncated=False):
    return parse_nuclei_jsonl(content, asset_id=ASSET, job_id=JOB, target_origin=origin,
                              max_findings=max_findings, truncated=truncated)


SAMPLE = jsonl(
    record(matcher="x-frame-options"),
    record(matcher="content-security-policy"),
    record("tech-detect", "nginx", name_override=None),
    record("tls-version", None, matched_at="api.example.com:443", type="ssl"),
)


class FakeRunner:
    """Stands in for ProcessRunner. Records argv; never starts anything."""

    def __init__(self, stdout=SAMPLE, exit_code=0, stderr="", timed_out=False, truncated=False, error=None):
        self.limits = ExecutionLimits(timeout_seconds=3600, stdout_limit_bytes=10 * 1024 * 1024,
                                      stderr_limit_bytes=65536, grace_seconds=5)
        self.calls: list[tuple[str, list[str], ExecutionLimits]] = []
        self.stdout, self.exit_code, self.stderr, self.timed_out, self.truncated, self.error = stdout, exit_code, stderr, timed_out, truncated, error

    def run(self, executable, args, *, limits=None):
        self.calls.append((executable, list(args), limits))
        if self.error:
            raise self.error
        return ProcessResult(
            executable=executable, exit_code=None if self.timed_out else self.exit_code,
            stdout=self.stdout, stderr=self.stderr, stdout_truncated=self.truncated,
            stderr_truncated=False, timed_out=self.timed_out, duration_seconds=0.01,
        )


def adapter(runner=None, proxy=PROXY) -> NucleiAdapter:
    return NucleiAdapter(runner or FakeRunner(), templates_dir=TEMPLATES, proxy_url=proxy)


@pytest.fixture(autouse=True)
def no_real_processes(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("Popen must not be called")))


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
def test_valid_configuration_and_defaults():
    cfg = validate_nuclei_config({})
    assert cfg == {"max_duration_minutes": 10, "mode": "passive", "spec_source": "asset_attribute",
                   "template_set": "baseline-headers", "max_requests_per_second": 2,
                   "request_timeout_seconds": 5, "max_findings": 100}
    seeded = validate_nuclei_config(SEEDED)  # the seeded api-passive profile stays valid: no migration
    assert seeded["max_duration_minutes"] == 60 and seeded["template_set"] == "baseline-headers"
    assert validate_nuclei_config({"max_findings": 500, "max_requests_per_second": 5})["max_findings"] == 500
    assert NucleiScanConfig.model_config["extra"] == "forbid"


@pytest.mark.parametrize("config,fragment", [
    ({"unexpected": 1}, "unexpected"),
    ({"mode": "active"}, "mode"),
    ({"mode": "aggressive"}, "mode"),
    ({"template_set": "all"}, "template_set"),
    ({"template_set": "cves"}, "template_set"),
    ({"template_set": "tls-baseline"}, "template_set"),  # vetted but disabled: ssl templates bypass the proxy
    ({"template_set": "../../etc/passwd"}, "template_set"),
    ({"templates": "/tmp/evil.yaml"}, "templates"),
    ({"template_path": "../../etc"}, "template_path"),
    ({"template_id": "CVE-2021-44228"}, "template_id"),
    ({"id": "cve-2021-44228"}, "id"),
    ({"tags": "cve,rce"}, "tags"),
    ({"etags": "info"}, "etags"),
    ({"severity": "critical"}, "severity"),
    ({"flags": "-dast"}, "flags"),
    ({"args": ["-headless"]}, "args"),
    ({"extra_args": "-tags rce"}, "extra_args"),
    ({"executable": "/bin/sh"}, "executable"),
    ({"proxy": "http://evil.example:8080"}, "proxy"),
    ({"target": "https://evil.example"}, "target"),
    ({"url": "https://evil.example"}, "url"),
    ({"hosts": ["evil.example"]}, "hosts"),
    ({"headers": {"Authorization": "x"}}, "nested"),
    ({"body": "{}"}, "body"),
    ({"fuzzing": True}, "fuzzing"),
    ({"api_token": "x"}, "credentials"),
    ({"max_requests_per_second": 0}, "max_requests_per_second"),
    ({"max_requests_per_second": 6}, "max_requests_per_second"),
    ({"max_requests_per_second": -5}, "max_requests_per_second"),
    ({"max_requests_per_second": "fast"}, "max_requests_per_second"),
    ({"max_duration_minutes": 4}, "max_duration_minutes"),
    ({"max_duration_minutes": 61}, "max_duration_minutes"),
    ({"request_timeout_seconds": 0}, "request_timeout_seconds"),
    ({"request_timeout_seconds": 11}, "request_timeout_seconds"),
    ({"max_findings": 0}, "max_findings"),
    ({"max_findings": 501}, "max_findings"),
    ({"max_findings": 1.5}, "max_findings"),
    ("not a dict", "object"),
])
def test_invalid_configuration_rejected(config, fragment):
    with pytest.raises(InvalidConfiguration) as exc:
        validate_nuclei_config(config)
    assert fragment in exc.value.detail


# --------------------------------------------------------------------------
# Allowlist and vendored templates
# --------------------------------------------------------------------------
def test_allowlist_is_small_concrete_and_yaml_only():
    assert set(TEMPLATE_ALLOWLIST) == {"baseline-headers"} and set(DISABLED_TEMPLATE_SETS) == {"tls-baseline"}
    assert not any(f.startswith("ssl/") for files in TEMPLATE_ALLOWLIST.values() for f in files)
    for name, files in {**TEMPLATE_ALLOWLIST, **DISABLED_TEMPLATE_SETS}.items():
        assert 1 <= len(files) <= 5, name
        for f in files:
            assert f.endswith(".yaml") and not f.startswith("/") and ".." not in f and "*" not in f, f


def test_template_paths_stay_inside_directory():
    paths = template_paths("baseline-headers", TEMPLATES)
    assert paths == [f"{TEMPLATES}/{f}" for f in TEMPLATE_ALLOWLIST["baseline-headers"]]
    for bad_dir in ("relative/dir", "/opt/../etc", "../x"):
        with pytest.raises(InvalidConfiguration):
            template_paths("baseline-headers", bad_dir)
    for unknown in ("everything", "tls-baseline"):
        with pytest.raises(InvalidConfiguration):
            template_paths(unknown, TEMPLATES)


def test_vendored_templates_match_allowlist_and_manifest():
    """The image contains exactly the allowlisted files, byte-identical to the
    reviewed ones: the manifest and the allowlist cannot drift apart."""
    manifest = {}
    for line in (VENDORED / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        digest, name = line.split(maxsplit=1)
        manifest[name.strip().lstrip("*")] = digest
    allowlisted = {f for files in {**TEMPLATE_ALLOWLIST, **DISABLED_TEMPLATE_SETS}.values() for f in files}
    assert set(manifest) == allowlisted
    on_disk = {p.relative_to(VENDORED).as_posix() for p in VENDORED.rglob("*.yaml")}
    assert on_disk == allowlisted
    for name, digest in manifest.items():
        assert hashlib.sha256((VENDORED / name).read_bytes()).hexdigest() == digest, name


def test_vendored_templates_contain_no_active_protocols():
    for path in VENDORED.rglob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        for marker in ("\ncode:", "\nheadless:", "\njavascript:", "\nfuzzing:", "{{interactsh","\nfile:", "\nworkflows:", "payloads:"):
            assert marker not in text, f"{path.name}: {marker.strip()}"
        for verb in ("POST", "PUT", "DELETE", "PATCH"):
            assert f"method: {verb}" not in text and f"\n        {verb} " not in text, f"{path.name}: {verb}"


# --------------------------------------------------------------------------
# Command construction
# --------------------------------------------------------------------------
def test_fixed_argv_shape():
    args = build_arguments({"max_requests_per_second": 3, "request_timeout_seconds": 7}, target(), TEMPLATES, proxy_url=PROXY)
    assert isinstance(args, list) and all(isinstance(a, str) for a in args)
    head = ["-silent", "-jsonl", "-omit-raw", "-duc", "-nc", "-no-stdin", "-no-interactsh",
            "-disable-unsigned-templates",
            "-retries", "0", "-c", "1", "-bulk-size", "1", "-rate-limit", "3", "-timeout", "7", "-proxy", PROXY]
    assert args[:len(head)] == head
    templates = [args[i + 1] for i, a in enumerate(args) if a == "-t"]
    assert templates == template_paths("baseline-headers", TEMPLATES)
    assert args[-2:] == ["-u", "https://api.example.com/v1"]
    assert args.count("-u") == 1 and args.count("-t") == len(templates) and args.count("-proxy") == 1


def test_only_bounded_numbers_vary():
    a = build_arguments({}, target(), TEMPLATES, proxy_url=PROXY)
    b = build_arguments({"max_requests_per_second": 5, "request_timeout_seconds": 10, "max_findings": 500, "max_duration_minutes": 60},
                        target(), TEMPLATES, proxy_url=PROXY)
    assert [(x, y) for x, y in zip(a, b) if x != y] == [("2", "5"), ("5", "10")] and len(a) == len(b)


def test_no_active_or_widening_flags_emitted():
    for cfg in ({}, {"max_requests_per_second": 5}, SEEDED):
        args = build_arguments(cfg, target(), TEMPLATES, proxy_url=PROXY)
        assert not FORBIDDEN_FLAGS & set(args)
        assert {"-no-interactsh", "-duc", "-omit-raw", "-disable-unsigned-templates"} <= set(args)
        assert not any(a.startswith(("-tags", "-id", "-w", "-fuzz", "-dast", "-headless", "-H", "-code", "-irr")) for a in args)


def test_proxy_is_server_controlled_and_validated():
    assert "-proxy" not in build_arguments({}, target(), TEMPLATES)  # builder alone; the adapter refuses to run like this
    for bad in ("socks5://proxy:1080", "http://user:pw@proxy:3128", "http://proxy:3128/path", "proxy:3128",
                "http://proxy", "http://proxy:3128 -tags rce", "https://proxy:3128"):
        with pytest.raises(InvalidConfiguration):
            build_arguments({}, target(), TEMPLATES, proxy_url=bad)


def test_local_network_flag_is_never_emitted():
    """With it Nuclei silently sends nothing through a proxy on a private
    address (verified against v3.11.1): a false clean result. The proxy
    enforces the destination policy instead."""
    for allow in (False, True):
        url = "http://10.0.0.5/api" if allow else "https://api.example.com/v1"
        args = build_arguments({}, target(url), TEMPLATES, proxy_url=PROXY, allow_private=allow)
        assert "-restrict-local-network-access" not in args and "-lna" not in args and args[-1] == url


def test_no_shell_metacharacters_can_reach_argv():
    for bad in ("https://api.example.com/v1;id", "https://api.example.com/`id`", "https://api.example.com/$(id)",
                "https://api.example.com/a|b", "https://api.example.com/x y", "https://api.example.com/a\nb",
                "https://api.example.com/&id", "https://api.example.com/>out"):
        with pytest.raises((UnsupportedTarget, ExecutionPolicyError)):
            build_arguments({}, target(bad), TEMPLATES)
    trimmed = build_arguments({}, target("https://api.example.com/\n"), TEMPLATES)
    assert trimmed[-1] == "https://api.example.com/" and not any(any(c in a for c in ";&|`$<>\n\r\x00") for a in trimmed)
    with pytest.raises((InvalidConfiguration, ExecutionPolicyError)):
        build_arguments({}, target(), "/opt/tpl;rm -rf /")


def test_no_directory_scanning():
    args = build_arguments({}, target(), TEMPLATES, proxy_url=PROXY)
    for i, a in enumerate(args):
        if a == "-t":
            assert args[i + 1].endswith(".yaml") and args[i + 1] != TEMPLATES
    assert TEMPLATES not in args


@pytest.mark.parametrize("value,asset_type,fragment", [
    ("api.example.com", AssetType.API, "not a valid API URL"),
    ("ftp://api.example.com", AssetType.API, "http or https"),
    ("https://user:pw@api.example.com", AssetType.API, "credentials"),
    ("https://api.example.com/#frag", AssetType.API, "fragment"),
    ("https://api.example.com:99999", AssetType.API, "invalid port"),
    ("http://localhost:8000", AssetType.API, "internal or single-label"),
    ("http://127.0.0.1:8000", AssetType.API, "private, loopback or reserved"),
    ("http://10.0.0.5/api", AssetType.API, "private, loopback or reserved"),
    ("http://172.16.4.4/api", AssetType.API, "private, loopback or reserved"),
    ("http://192.168.1.1/api", AssetType.API, "private, loopback or reserved"),
    ("http://169.254.169.254/latest", AssetType.API, "private, loopback or reserved"),
    ("http://100.64.0.1/", AssetType.API, "private, loopback or reserved"),
    ("http://[::ffff:10.0.0.1]/", AssetType.API, "private, loopback or reserved"),
    ("http://198.18.0.1/", AssetType.API, "private, loopback or reserved"),
    ("http://[::1]:8000/", AssetType.API, "private, loopback or reserved"),
    ("http://[fe80::1]/", AssetType.API, "private, loopback or reserved"),
    ("http://[fd00::1]/", AssetType.API, "private, loopback or reserved"),
    ("http://host.docker.internal:5433", AssetType.API, "internal or single-label"),
    ("http://postgres:5432", AssetType.API, "internal or single-label"),
    ("https://shop.example.com", AssetType.WEB_APPLICATION, "does not support asset type"),
    ("shop.example.com", AssetType.DOMAIN, "does not support asset type"),
])
def test_unsupported_targets_rejected(value, asset_type, fragment):
    with pytest.raises(UnsupportedTarget) as exc:
        build_arguments({}, target(value, asset_type), TEMPLATES)
    assert fragment in exc.value.detail


def test_private_target_only_with_operator_consent():
    with pytest.raises(UnsupportedTarget):
        approved_target_url(target("http://10.0.0.5/api"))
    assert approved_target_url(target("http://10.0.0.5/api"), allow_private=True) == "http://10.0.0.5/api"


def test_target_cannot_be_overridden_by_config():
    with pytest.raises(InvalidConfiguration):
        build_arguments({"target": "https://evil.example"}, target(), TEMPLATES)
    args = build_arguments({}, target("https://api.example.com/v2"), TEMPLATES)
    assert args[args.index("-u") + 1] == "https://api.example.com/v2" and "evil" not in " ".join(args)


def test_argv_passes_process_runner_validation():
    from app.workers.execution import validate_arguments
    args = build_arguments(SEEDED, target(), TEMPLATES, proxy_url=PROXY)
    assert validate_arguments(args) == args and len(args) <= 128


# --------------------------------------------------------------------------
# JSONL parser
# --------------------------------------------------------------------------
def test_parse_valid_records():
    findings, stats = parse(SAMPLE)
    assert len(findings) == 4 and stats.records_valid == 4 and stats.findings_kept == 4
    first = findings[0]
    assert first.title == "HTTP Missing Security Headers (x-frame-options)"
    assert first.severity is Severity.INFORMATIONAL and first.confidence is Confidence.TENTATIVE
    assert first.scanner == "nuclei-api" and first.scanner_finding_id == "http-missing-security-headers"
    assert first.location == "https://api.example.com/v1" and first.asset_id == ASSET
    assert first.references == ["https://owasp.org/www-project-secure-headers/"]
    assert findings[3].location == "api.example.com:443"
    assert stats.by_severity["informational"] == 4


def test_empty_output_is_a_clean_result():
    for content in ("", "\n\n", "   \n"):
        findings, stats = parse(content)
        assert findings == [] and stats.records_valid == 0 and stats.lines_total == 0


def test_secret_bearing_fields_are_never_persisted():
    findings, _ = parse(SAMPLE)
    dumped = json.dumps([f.model_dump(mode="json") for f in findings])
    for secret in ("SECRET-REQUEST-TOKEN", "SECRET-RESPONSE-COOKIE", "SECRET-CURL-TOKEN", "SECRET-EXTRACTED-VALUE",
                   "Authorization", "Set-Cookie", "curl ", "93.184.216.34"):
        assert secret not in dumped
    assert all(len(f.evidence) == 1 and len(f.evidence[0].excerpt) <= nuclei_results.MAX_EXCERPT for f in findings)


def test_malformed_lines_are_skipped_not_fatal():
    content = jsonl("{not json", record(), "[1, 2, 3]", '"just a string"', record(matcher="hsts"), '{"template-id": "x"}')
    findings, stats = parse(content)
    assert len(findings) == 2 and stats.skipped_malformed == 1 and stats.skipped_invalid == 3


def test_output_with_no_usable_record_is_rejected():
    with pytest.raises(OutputParsingFailure):
        parse(jsonl("{broken", "also broken"))
    with pytest.raises(OutputParsingFailure):
        parse("[FTL] Could not run nuclei: no templates provided for scan\n")


def test_unknown_severity_record_is_skipped():
    findings, stats = parse(jsonl(record(severity="catastrophic"), record(matcher="hsts", severity="medium")))
    assert [f.severity for f in findings] == [Severity.MEDIUM] and stats.skipped_invalid == 1


@pytest.mark.parametrize("matched_at", [
    "https://evil.example/v1",                 # other host
    "http://api.example.com/v1",               # other scheme
    "https://api.example.com:8443/v1",         # other port
    "https://api.example.com.evil.example/",   # suffix trick
    "https://api.example.com@evil.example/",   # userinfo trick
    "https://user:pw@api.example.com/",        # credentials in URL
    "evil.example:443",
    "api.example.com:8443",
    "169.254.169.254:80",
    "https://api.example.com/a b",
    "",
])
def test_out_of_scope_matches_are_dropped(matched_at):
    findings, stats = parse(jsonl(record(), record(matcher="other", matched_at=matched_at, host="", url="")))
    assert len(findings) == 1 and stats.dropped_out_of_scope == 1
    assert normalise_location(matched_at, ORIGIN) is None


def test_location_normalisation():
    assert normalise_location("https://api.example.com/v1/users?token=abc#x", ORIGIN) == "https://api.example.com/v1/users"
    assert normalise_location("https://API.example.com:443/", ORIGIN) == "https://api.example.com/"
    assert normalise_location("api.example.com:443", ORIGIN) == "api.example.com:443"
    assert normalise_location("api.example.com", ORIGIN) == "api.example.com:443"
    assert normalise_location("[2001:db8::1]:8443", "https://[2001:db8::1]:8443") == "2001:db8::1:8443"


def test_fingerprints_are_stable_and_distinct():
    a = record()
    b = dict(reversed(list(record(timestamp="2030-01-01T00:00:00Z", ip="1.2.3.4",
                                  matched_at="https://api.example.com/v1?cache=123").items())))
    fa = parse(jsonl(a))[0][0].fingerprint
    fb = parse(jsonl(b))[0][0].fingerprint
    def fp(template, matcher, location):
        return compute_finding_fingerprint(asset_id=ASSET, scanner="nuclei-api", rule_id=template, title="x",
                                           location=location, identity_extra=matcher)

    assert fa == fb == fp("http-missing-security-headers", "x-frame-options", "https://api.example.com/v1")
    assert len(fa) == 64
    others = {fp("http-missing-security-headers", "hsts", "https://api.example.com/v1"),
              fp("tech-detect", "x-frame-options", "https://api.example.com/v1"),
              fp("http-missing-security-headers", "x-frame-options", "https://api.example.com/v2")}
    assert fa not in others and len(others) == 3


def test_duplicates_within_a_run_are_collapsed():
    findings, stats = parse(jsonl(record(), record(), record(matched_at="https://api.example.com/v1?x=1")))
    assert len(findings) == 1 and stats.dropped_duplicate == 2


def test_findings_limit_and_truncation_flag():
    many = jsonl(*[record(matcher=f"m{i}") for i in range(30)])
    findings, stats = parse(many, max_findings=10)
    assert len(findings) == 10 and stats.truncated is True
    findings, stats = parse(many, max_findings=10_000)  # the hard cap wins over any argument
    assert len(findings) == 30 and stats.truncated is False


def test_truncated_output_drops_the_cut_last_line():
    cut = jsonl(record(), record(matcher="hsts")) + '{"template-id": "tech-de'
    findings, stats = parse(cut, truncated=True)
    assert len(findings) == 2 and stats.truncated is True and stats.skipped_malformed == 0


def test_size_ceilings(monkeypatch):
    monkeypatch.setattr(nuclei_results, "MAX_LINE_BYTES", 2000)
    big = record(matcher="big")
    big["info"]["description"] = "A" * 5000
    findings, stats = parse(jsonl(record(), big))
    assert len(findings) == 1 and stats.skipped_oversized == 1
    monkeypatch.setattr(nuclei_results, "MAX_JSONL_BYTES", 1000)
    with pytest.raises(OutputParsingFailure):
        parse(jsonl(*[record(matcher=f"m{i}") for i in range(5)]))
    monkeypatch.setattr(nuclei_results, "MAX_JSONL_BYTES", 10 * 1024 * 1024)
    monkeypatch.setattr(nuclei_results, "MAX_LINES_EXAMINED", 3)
    findings, stats = parse(jsonl(*[record(matcher=f"m{i}") for i in range(10)]))
    assert len(findings) == 3 and stats.truncated is True


def test_classification_fields_are_bounded_and_validated():
    rec = record(severity="high")
    rec["info"]["classification"] = {
        "cve-id": ["CVE-2024-12345", "cve-2023-0001", "not-a-cve", "CVE-2024-12345"] + [f"CVE-2020-{10000 + i}" for i in range(30)],
        "cwe-id": ["cwe-oops", "CWE-693"], "cvss-score": 7.5,
        "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    }
    rec["info"]["reference"] = ["javascript:alert(1)", "https://ok.example/a b"] + [f"https://ref.example/{i}" for i in range(30)]
    f = parse(jsonl(rec))[0][0]
    assert f.cve_ids[:2] == ["CVE-2024-12345", "CVE-2023-0001"] and len(f.cve_ids) == nuclei_results.MAX_CVES
    assert f.cwe_id == "CWE-693" and f.cvss.base_score == 7.5 and f.cvss.version == "3.1"
    assert len(f.references) == nuclei_results.MAX_REFERENCES and all(r.startswith("https://ref.example/") for r in f.references)


def test_incomplete_cvss_is_not_invented():
    rec = record()
    rec["info"]["classification"] = {"cvss-score": 9.8}  # score without a vector
    findings, stats = parse(jsonl(rec))
    assert findings[0].cvss is None and stats.cvss_incomplete == 1


def test_parser_requires_a_normalised_origin():
    for bad in ("api.example.com", "https://api.example.com/v1", "ftp://api.example.com"):
        with pytest.raises(Exception):
            parse(SAMPLE, origin=bad)


# --------------------------------------------------------------------------
# Adapter
# --------------------------------------------------------------------------
def test_capabilities():
    caps = NucleiAdapter.capabilities
    assert caps.scanner_id == "nuclei-api" and caps.module is ScanModule.API and caps.implemented is True
    assert caps.asset_types == frozenset({AssetType.API}) and getattr(caps, "synthetic", False) is False


def test_adapter_run_success():
    runner = FakeRunner()
    result = adapter(runner).run(JOB, target(), {"max_duration_minutes": 60})
    assert result.status is ExecutionStatus.SUCCEEDED, result.error
    assert len(result.findings) == 4
    executable, args, limits = runner.calls[0]
    assert executable == "nuclei" and args[-2:] == ["-u", "https://api.example.com/v1"]
    assert args[args.index("-proxy") + 1] == PROXY
    assert limits.timeout_seconds == NUCLEI_MAX_RUNTIME_SECONDS  # 60 min requested, capped at 15
    meta = result.metadata
    assert meta["nuclei_version"] == "3.11.1" and meta["templates_release"] == "v10.5.1"
    assert meta["template_set"] == "baseline-headers" and meta["via_egress_proxy"] is True
    assert meta["findings_kept"] == 4 and meta["dropped_out_of_scope"] == 0 and meta["output_format"] == "jsonl"
    assert meta["target_response_observed"] is True


def test_adapter_clean_run_with_no_matches():
    result = adapter(FakeRunner(stdout="")).run(JOB, target(), {})
    assert result.status is ExecutionStatus.SUCCEEDED and result.findings == [] and result.metadata["findings_kept"] == 0
    assert result.metadata["target_response_observed"] is False  # empty output is not proof of a clean target


def test_adapter_fails_closed_without_egress_proxy(monkeypatch):
    runner = FakeRunner()
    monkeypatch.setattr("app.scanners.api.nuclei.get_settings", lambda: type("S", (), {
        "scanner_egress_proxy_url": None, "scanner_allow_private_targets": False, "nuclei_templates_dir": TEMPLATES})())
    result = NucleiAdapter(runner, templates_dir=TEMPLATES).run(JOB, target(), {})
    assert result.status is ExecutionStatus.ADAPTER_UNAVAILABLE and "egress proxy" in result.error.detail
    assert runner.calls == []


def test_adapter_unavailable_when_executable_not_allowlisted(monkeypatch):
    monkeypatch.setattr("app.scanners.api.nuclei.get_settings", lambda: type("S", (), {
        "scanner_executables": "", "execution_max_duration_seconds": 3600, "scanner_egress_proxy_url": PROXY,
        "scanner_allow_private_targets": False, "nuclei_templates_dir": TEMPLATES,
        "execution_stdout_limit_bytes": 1024 * 1024, "execution_stderr_limit_bytes": 65536, "execution_grace_seconds": 5})())
    assert NucleiAdapter().run(JOB, target(), {}).status is ExecutionStatus.ADAPTER_UNAVAILABLE
    missing = adapter(FakeRunner(error=ExecutionPolicyError("executable 'nuclei' is not allowlisted")))
    assert missing.run(JOB, target(), {}).status is ExecutionStatus.ADAPTER_UNAVAILABLE


@pytest.mark.parametrize("runner,status", [
    (FakeRunner(timed_out=True), ExecutionStatus.TIMED_OUT),
    (FakeRunner(exit_code=1, stderr='[FTL] Program exiting: cause="all proxies are dead"'), ExecutionStatus.EXECUTION_FAILED),
    (FakeRunner(exit_code=2, stderr="flag provided but not defined"), ExecutionStatus.EXECUTION_FAILED),
    (FakeRunner(stdout="[FTL] not json at all\n"), ExecutionStatus.PARSING_FAILED),
])
def test_adapter_failure_mapping(runner, status):
    result = adapter(runner).run(JOB, target(), {})
    assert result.status is status and result.findings == []


def test_adapter_rejects_bad_input_before_execution():
    runner = FakeRunner()
    a = adapter(runner)
    assert a.run(JOB, target(), {"tags": "rce"}).status is ExecutionStatus.INVALID_CONFIGURATION
    assert a.run(JOB, target("http://169.254.169.254/"), {}).status is ExecutionStatus.UNSUPPORTED_TARGET
    assert a.run(JOB, target("https://shop.example.com", AssetType.WEB_APPLICATION), {}).status is ExecutionStatus.UNSUPPORTED_TARGET
    assert runner.calls == []


def test_adapter_drops_matches_for_other_hosts():
    out = jsonl(record(), record(matcher="redirected", matched_at="https://evil.example/"))
    result = adapter(FakeRunner(stdout=out)).run(JOB, target(), {})
    assert len(result.findings) == 1 and result.metadata["dropped_out_of_scope"] == 1


def test_adapter_truncated_output_is_reported():
    result = adapter(FakeRunner(stdout=jsonl(record()) + '{"templ', truncated=True)).run(JOB, target(), {})
    assert result.status is ExecutionStatus.SUCCEEDED and len(result.findings) == 1
    assert result.metadata["results_truncated"] is True and result.metadata["output_truncated"] is True


def test_stats_do_not_leak_between_runs():
    a = adapter(FakeRunner())
    a.run(JOB, target(), {})
    assert getattr(a._local, "stats", None) is None and getattr(a._local, "template_set", None) is None


# --------------------------------------------------------------------------
# Registry and seeded profile
# --------------------------------------------------------------------------
def test_registry_exposes_real_adapter():
    registered = registry.get("nuclei-api")
    assert isinstance(registered, NucleiAdapter) and registered.capabilities.implemented
    assert registered.validate_config(SEEDED)["max_requests_per_second"] == 5


def test_api_passive_profile_is_implemented(client, analyst_headers):
    profiles = {p["key"]: p for p in client.get("/api/v1/scan-profiles", headers=analyst_headers).json()}
    api = profiles["api-passive"]
    assert api["adapter_implemented"] is True and api["scanner_adapter"] == "nuclei-api"
    assert api["supported_asset_types"] == ["api"]


# --------------------------------------------------------------------------
# Worker integration (fake process; authorization and audit are real)
# --------------------------------------------------------------------------
@pytest.fixture
def api_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "api-passive"))


@pytest.fixture
def api_asset(db, project_a) -> Asset:
    asset = Asset(project_id=project_a.id, name="Public API", asset_type=AssetType.API, target="https://api.example.com/v1")
    db.add(asset)
    db.commit()
    return asset


@pytest.fixture
def approved_api_asset(db, authorization, api_asset, admin) -> Asset:
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=api_asset.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    return api_asset


@pytest.fixture
def fake_nuclei(monkeypatch):
    runner = FakeRunner()
    registered = registry.get("nuclei-api")
    monkeypatch.setattr(registered, "_runner", runner)
    monkeypatch.setattr(registered, "_proxy_url", PROXY)
    monkeypatch.setattr(registered, "_templates_dir", TEMPLATES)
    return runner


def nuclei_job(db, project, asset, profile, admin, **overrides):
    return scan_job_service.create_scan_job(db, project.id, ScanJobCreate(asset_id=asset.id, profile_id=profile.id, config_overrides=overrides or None), admin)


def test_worker_runs_nuclei_job_end_to_end(db, project_a, approved_api_asset, api_profile, admin, fake_nuclei):
    from tests.test_worker import events, make_worker
    job = nuclei_job(db, project_a, approved_api_asset, api_profile, admin, template_set="baseline-headers")
    assert job.scanner == "nuclei-api" and job.config["template_set"] == "baseline-headers"
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.COMPLETED, job.error_message
    executable, args, _ = fake_nuclei.calls[0]
    assert executable == "nuclei" and args[-1] == approved_api_asset.target and "-proxy" in args
    done = events(db, job.id, "execution.completed")[0]
    assert done.metadata_["finding_count"] == 4 and done.metadata_["synthetic"] is False
    assert done.metadata_["templates_release"] == "v10.5.1" and done.metadata_["dropped_out_of_scope"] == 0
    audit_text = json.dumps([e.metadata_ for e in events(db, job.id)], default=str)
    assert "SECRET" not in audit_text and "Authorization" not in audit_text
    stored = db.scalars(select(Finding).where(Finding.asset_id == approved_api_asset.id)).all()   # Day 14: persisted
    assert len(stored) == 4 and all(f.scanner == "nuclei-api" and f.scanner_severity == "info" for f in stored)
    assert done.metadata_["findings_created"] == 4
    assert "SECRET" not in json.dumps([[o.evidence_excerpt, o.metadata_] for f in stored for o in f.occurrences])


def test_worker_fails_job_without_egress_proxy(db, project_a, approved_api_asset, api_profile, admin, fake_nuclei, monkeypatch):
    from tests.test_worker import events, make_worker
    monkeypatch.setattr(registry.get("nuclei-api"), "_proxy_url", None)
    monkeypatch.setattr("app.scanners.api.nuclei.get_settings", lambda: type("S", (), {
        "scanner_egress_proxy_url": None, "scanner_allow_private_targets": False, "nuclei_templates_dir": TEMPLATES})())
    job = nuclei_job(db, project_a, approved_api_asset, api_profile, admin)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and "egress proxy" in job.error_message
    assert events(db, job.id, "execution.failed")[0].metadata_["error_category"] == "adapter_unavailable"
    assert fake_nuclei.calls == []


def test_unapproved_api_asset_cannot_be_queued(db, project_a, api_asset, api_profile, admin, authorization, fake_nuclei):
    from app.services.exceptions import ScanNotAuthorized
    api_asset.is_in_scope = True  # the cached flag is never trusted
    db.commit()
    with pytest.raises(ScanNotAuthorized):
        nuclei_job(db, project_a, api_asset, api_profile, admin)
    assert fake_nuclei.calls == []


def test_worker_rejects_nuclei_job_after_revocation(client, db, project_a, approved_api_asset, api_profile, authorization, admin, admin_headers, fake_nuclei):
    from tests.test_worker import make_worker
    job = nuclei_job(db, project_a, approved_api_asset, api_profile, admin)
    client.post(f"/api/v1/authorizations/{authorization.id}/revoke", json={"reason": "stop"}, headers=admin_headers)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and fake_nuclei.calls == []


def test_worker_rejects_nuclei_job_when_scope_revision_changes(db, project_a, approved_api_asset, api_profile, authorization, asset_a2, admin, fake_nuclei):
    from tests.test_worker import events, make_worker
    job = nuclei_job(db, project_a, approved_api_asset, api_profile, admin)
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a2.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and events(db, job.id, "authorization.mismatch")
    assert fake_nuclei.calls == []


def test_api_cannot_smuggle_nuclei_options(client, db, project_a, approved_api_asset, api_profile, admin_headers):
    for overrides in ({"tags": "cve"}, {"template_id": "CVE-2021-44228"}, {"templates": "/tmp/x.yaml"}, {"extra_args": "-dast"},
                      {"target": "https://evil.example"}, {"proxy": "http://evil.example:1"}, {"mode": "active"},
                      {"template_set": "all"}, {"max_requests_per_second": 50}, {"executable": "/bin/sh"}):
        r = client.post(f"/api/v1/projects/{project_a.id}/scan-jobs",
                        json={"asset_id": str(approved_api_asset.id), "profile_id": str(api_profile.id), "config_overrides": overrides},
                        headers=admin_headers)
        assert r.status_code == 422, (overrides, r.status_code, r.text)


def test_web_asset_cannot_use_api_profile(client, db, project_a, authorization, api_profile, admin, admin_headers):
    web = Asset(project_id=project_a.id, name="Shop", asset_type=AssetType.WEB_APPLICATION, target="https://shop.example.com")
    db.add(web)
    db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=web.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    r = client.post(f"/api/v1/projects/{project_a.id}/scan-jobs",
                    json={"asset_id": str(web.id), "profile_id": str(api_profile.id)}, headers=admin_headers)
    assert r.status_code in (409, 422), r.text
