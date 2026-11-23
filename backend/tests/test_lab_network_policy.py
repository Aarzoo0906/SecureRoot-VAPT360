"""Day 2 local lab: private targets are allowed ONLY inside SCANNER_LAB_NETWORKS.

The broad operator switches (ZAP_ALLOW_PRIVATE_TARGETS,
SCANNER_ALLOW_PRIVATE_TARGETS) stay off; the lab subnet is the single
exception, and loopback / link-local / other private ranges stay refused.
"""
import uuid

import pytest

from app.core.config import get_settings
from app.models.enums import AssetType
from app.scanners.api.nuclei import approved_target_url
from app.scanners.errors import UnsupportedTarget
from app.scanners.registry import registry
from app.scanners.schemas import ScanTarget

LAB = "10.250.250.0/24"


def web(url):
    return ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.WEB_APPLICATION, target=url)


def api(url):
    return ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.API, target=url)


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.setattr(get_settings(), "scanner_lab_networks", LAB)
    monkeypatch.setattr(get_settings(), "zap_allow_private_targets", False)
    monkeypatch.setattr(get_settings(), "scanner_allow_private_targets", False)


def test_zap_accepts_only_the_lab_subnet(lab):
    zap = registry.get("zap-baseline")
    zap.check_target(web("http://10.250.250.10/"))
    for url in ("http://10.250.251.10/", "http://192.168.1.10/", "http://127.0.0.1/", "http://169.254.169.254/",
                "http://172.17.0.1/", "http://localhost/", "http://lab-web/"):
        with pytest.raises(UnsupportedTarget):
            zap.check_target(web(url))


def test_nuclei_accepts_only_the_lab_subnet(lab):
    assert approved_target_url(api("http://10.250.250.10/api/")) == "http://10.250.250.10/api/"
    for url in ("http://10.0.0.5/api/", "http://127.0.0.1/api/", "http://[::1]/api/", "http://lab-web/api/"):
        with pytest.raises(UnsupportedTarget):
            approved_target_url(api(url))


def test_without_lab_setting_private_lab_ip_is_refused(monkeypatch):
    monkeypatch.setattr(get_settings(), "scanner_lab_networks", "")
    monkeypatch.setattr(get_settings(), "zap_allow_private_targets", False)
    with pytest.raises(UnsupportedTarget):
        registry.get("zap-baseline").check_target(web("http://10.250.250.10/"))
    with pytest.raises(UnsupportedTarget):
        approved_target_url(api("http://10.250.250.10/api/"))


def test_public_targets_unaffected(lab):
    registry.get("zap-baseline").check_target(web("https://93.184.215.9/"))
    assert approved_target_url(api("https://93.184.215.9/v1/"))


def test_compose_and_proxy_lab_wiring_is_narrow():
    """The lab subnet in compose, the proxy rule and the documented value agree,
    and the proxy refuses lab hosts as clients before anything else."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    squid = (root / "infra" / "egress-proxy" / "squid.conf").read_text(encoding="utf-8")
    assert "subnet: 10.250.250.0/24" in compose and "internal: true" in compose.split("scanner_lab:\n    name:")[1][:200]
    rules = [line for line in squid.splitlines() if line.startswith("http_access")]
    assert rules[0] == "http_access deny lab_src"
    assert "http_access allow clients lab_dst lab_port" in rules
    assert rules.index("http_access allow clients lab_dst lab_port") < rules.index("http_access deny denied_dst")
    assert "acl lab_port port 80" in squid
    assert 'SCANNER_ALLOW_PRIVATE_TARGETS: "false"' in compose
