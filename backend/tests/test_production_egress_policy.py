"""Demo egress lockdown and worker feature flags in the production compose (2026-12-11).

Static checks (no Docker, no database): the lab-only Squid policy has exactly one allow rule, the production
compose mounts it by default, and the worker receives the feature flags the container-scan adapter checks,
all defaulting to off. The live allow/deny behaviour was verified separately against a real Squid.
"""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "infra" / "egress-proxy" / "squid.demo.conf"
COMPOSE = ROOT / "deploy" / "docker-compose.production.yml"


def _rules(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip().startswith("http_access")]


def test_demo_policy_allows_only_the_lab_on_port_80():
    text = DEMO.read_text(encoding="utf-8")
    rules = _rules(text)
    allows = [r for r in rules if r.startswith("http_access allow")]
    assert allows == ["http_access allow clients lab_dst lab_port"]
    assert rules[0] == "http_access deny lab_src"          # lab hosts never become clients
    assert rules[-1] == "http_access deny all"             # default deny
    assert "http_access deny CONNECT" in rules             # no HTTPS tunnels at all
    assert rules.index("http_access deny CONNECT") < rules.index("http_access allow clients lab_dst lab_port")
    assert "acl lab_dst dst 10.250.250.0/24" in text
    assert "acl lab_port port 80" in text
    assert "include /run/vapt360-squid/listen.conf" in text  # same listener selection as the standard policy
    directives = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert not any("dstdomain" in line for line in directives)  # no named external destination (registries)


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


def test_production_egress_proxy_mounts_the_demo_policy_by_default():
    proxy = _compose()["services"]["egress-proxy"]
    mounts = proxy["volumes"]
    assert "${VAPT360_EGRESS_POLICY_FILE:-../infra/egress-proxy/squid.demo.conf}:/etc/squid/squid.conf:ro" in mounts
    assert proxy["read_only"] is True
    assert "ports" not in proxy


def test_worker_receives_the_container_feature_flags_defaulting_off():
    env = _compose()["services"]["worker"]["environment"]
    for flag in ("FEATURE_SBOM_ENABLED", "FEATURE_SBOM_VULNERABILITIES_ENABLED", "FEATURE_CONTAINER_SCANNING_ENABLED"):
        assert env[flag] == "${%s:-false}" % flag
    assert env["CONTAINER_REGISTRY_ALLOWLIST"] == "${CONTAINER_REGISTRY_ALLOWLIST:-}"


def test_worker_flags_match_the_ones_the_adapter_checks():
    adapter = (ROOT / "backend" / "app" / "scanners" / "container" / "syft_image.py").read_text(encoding="utf-8")
    for attr in ("feature_sbom_enabled", "feature_sbom_vulnerabilities_enabled", "feature_container_scanning_enabled"):
        assert f"settings.{attr}" in adapter


def test_only_the_reverse_proxy_publishes_ports():
    services = _compose()["services"]
    assert [name for name, svc in services.items() if svc.get("ports")] == ["proxy"]
