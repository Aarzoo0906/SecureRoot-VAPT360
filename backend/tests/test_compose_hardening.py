"""docker-compose.yml hardening (2026-11-23): pinned images, K13 health check."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SERVICES = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]


def test_third_party_images_are_pinned_by_digest():
    for name in ("zap", "postgres", "lab-web", "lab-net", "mobsf"):
        image = SERVICES[name]["image"]
        assert "@sha256:" in image and len(image.split("@sha256:")[1]) == 64, name


def test_worker_health_check_timeout_has_margin():
    hc = SERVICES["worker"]["healthcheck"]
    assert hc["timeout"] == "30s" and hc["retries"] >= 3
