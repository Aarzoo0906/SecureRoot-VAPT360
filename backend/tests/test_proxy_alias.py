"""Scanners reach the egress proxy only through an egress_control-scoped alias
(2026-11-19 audit). Static checks of docker-compose.yml; nothing is started.

Why: the worker shares two networks with the proxy (egress_control and
scanner_lab). Docker does not guarantee which address the plain service name
returns in that case, and Squid listens only on its egress-control address.
A network-scoped alias is answered only on the network it is defined on, so
`egress-proxy-control` can only ever be the egress-control address, and lab
hosts cannot resolve it at all."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
ALIAS = "egress-proxy-control"


def _networks(service):
    nets = SERVICES[service]["networks"]
    return nets if isinstance(nets, dict) else {n: None for n in nets}


def test_alias_is_defined_only_on_egress_control():
    nets = _networks("egress-proxy")
    assert set(nets) == {"egress_control", "scanner_egress", "scanner_lab"}
    assert nets["egress_control"]["aliases"] == [ALIAS]
    for other in ("scanner_egress", "scanner_lab"):
        assert not (nets[other] or {}).get("aliases"), other
    for name, svc in SERVICES.items():           # no other service claims the name
        for net, cfg in (_networks(name).items() if "networks" in svc else []):
            if name != "egress-proxy":
                assert ALIAS not in ((cfg or {}).get("aliases") or []), (name, net)


def test_egress_control_is_internal():
    assert COMPOSE["networks"]["egress_control"]["internal"] is True


def test_worker_and_zap_use_the_alias_and_share_its_network():
    assert SERVICES["worker"]["environment"]["SCANNER_EGRESS_PROXY_URL"] == f"http://{ALIAS}:3128"
    zap_cmd = " ".join(SERVICES["zap"]["command"]) if isinstance(SERVICES["zap"]["command"], list) else SERVICES["zap"]["command"]
    assert f"network.connection.httpProxy.host={ALIAS}" in zap_cmd
    assert "httpProxy.host=egress-proxy " not in zap_cmd
    for svc in ("worker", "zap"):
        assert "egress_control" in _networks(svc), svc


def test_lab_hosts_cannot_reach_the_alias_network():
    for svc in ("lab-web", "lab-net"):
        assert set(_networks(svc)) == {"scanner_lab"}, svc


def test_isolation_probe_checks_alias_and_plain_name_from_the_lab():
    probe = (ROOT / "infra" / "lab" / "isolation_probe.py").read_text(encoding="utf-8")
    assert f'("{ALIAS}", 3128)' in probe and '("egress-proxy", 3128)' in probe


def test_proxy_lab_address_is_pinned_inside_the_lab_exclusion():
    """The lab scope excludes 10.250.250.0/29 (gateway + proxy). The proxy's lab
    address must be fixed inside it, never dynamic, and clear of lab targets."""
    import ipaddress
    lab = _networks("egress-proxy")["scanner_lab"] or {}
    pinned = ipaddress.ip_address(lab.get("ipv4_address", "0.0.0.0"))
    assert pinned in ipaddress.ip_network("10.250.250.0/29")
    assert pinned != ipaddress.ip_address("10.250.250.1")          # not the gateway
    targets = {ipaddress.ip_address((_networks(s)["scanner_lab"] or {})["ipv4_address"]) for s in ("lab-web", "lab-net")}
    assert pinned not in targets and all(t not in ipaddress.ip_network("10.250.250.0/29") for t in targets)
