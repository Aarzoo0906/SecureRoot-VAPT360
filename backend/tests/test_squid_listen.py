"""Squid listener selection (infra/egress-proxy/select_listen.py) and config wiring.

Pure logic: no container, no Squid, no network access."""
import importlib.util
import ipaddress
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2] / "infra" / "egress-proxy"
spec = importlib.util.spec_from_file_location("select_listen", ROOT / "select_listen.py")
sl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sl)

ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth2\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth0\t000013AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth1\t00FAFA0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
eth2\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
"""
# eth0 = egress_control (internal), eth1 = scanner_lab, eth2 = scanner_egress (default route)
ADDRS = {"lo": "127.0.0.1", "eth0": "172.19.0.3", "eth1": "10.250.250.2", "eth2": "172.18.0.2"}


def test_default_route_interface_is_detected():
    assert sl.default_route_interfaces(ROUTES) == {"eth2"}


def test_chooses_only_the_egress_control_address():
    assert sl.choose(ADDRS, {"eth2"}) == "172.19.0.3"
    assert sl.render("172.19.0.3") == "http_port 172.19.0.3:3128\nhttp_port 127.0.0.1:3128\n"


@pytest.mark.parametrize("addrs, default", [
    ({"lo": "127.0.0.1", "eth1": "10.250.250.2", "eth2": "172.18.0.2"}, {"eth2"}),     # no egress_control
    ({**ADDRS, "eth3": "172.20.0.5"}, {"eth2"}),                                        # an unexpected extra network
    (ADDRS, set()),                                                                     # no default route: ambiguous
])
def test_fails_closed_when_not_exactly_one_candidate(addrs, default):
    with pytest.raises(SystemExit):
        sl.choose(addrs, default)


def test_lab_subnet_is_never_chosen_even_without_a_default_route():
    with pytest.raises(SystemExit):
        sl.choose({"eth1": "10.250.250.2"}, set(), ipaddress.ip_network("10.250.250.0/24"))


def test_squid_conf_has_no_wildcard_listener_and_includes_the_selection():
    lines = [l.strip() for l in (ROOT / "squid.conf").read_text().splitlines() if l.strip() and not l.strip().startswith("#")]
    assert not [l for l in lines if l.startswith("http_port")]
    assert "include /run/vapt360-squid/listen.conf" in lines
    # the lab deny still comes first
    rules = [l for l in lines if l.startswith("http_access")]
    assert rules[0] == "http_access deny lab_src" and rules[-1] == "http_access deny all"


def test_both_proxy_images_run_the_selector_before_squid():
    for dockerfile in (ROOT / "Dockerfile", ROOT.parent / "offline-refresh" / "Dockerfile.egress-proxy"):
        text = dockerfile.read_text()
        assert "select_listen.py && exec squid -N" in text and "squid -k parse" in text
