"""Live lab check for the Day 2 adapters (SecureRoot VAPT360).

Run INSIDE the worker container (real scanners, real settings, real lab):

    python -I /tmp/live_adapter_check.py <check> [apk_path]
    check: nmap | nmap-unreachable | nmap-cancel | nuclei | openapi | zap | mobsf

Only lab targets (10.250.250.0/24) are used. Adapters never persist anything;
this script writes nothing to the database (the ZAP/MobSF serialisation locks
are PostgreSQL advisory locks). Output: status, version, run metadata and a
findings summary - never secrets (metadata is secret-free by schema).
"""
import hashlib
import json
import sys
import threading
import time
import uuid
from collections import Counter

from sqlalchemy import select

from app.db.session import SessionLocal
from app.models.enums import AssetType
from app.models.scan_profile import ScanProfile
from app.scanners.registry import registry
from app.scanners.schemas import ScanTarget
from app.workers.cancellation import CancelToken, active

LAB_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "VAPT360 Lab API", "version": "1.0.0"},
    "servers": [{"url": "http://10.250.250.10/api"}],
    "paths": {
        "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                                  "responses": {"200": {"description": "an order"}}}},
        "/admin/users": {"delete": {"responses": {"204": {"description": "deleted"}}}},
    },
}


def profile_config(key: str) -> dict:
    with SessionLocal() as db:
        return dict(db.scalar(select(ScanProfile).where(ScanProfile.key == key)).config)


def target(asset_type: AssetType, value: str, **attrs) -> ScanTarget:
    return ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=asset_type, target=value, attributes=attrs)


def report(name: str, result, started: float) -> None:
    sev = Counter(f.severity.value for f in result.findings)
    print(json.dumps({
        "check": name, "status": result.status.value, "scanner_version": result.scanner_version,
        "seconds": round(time.monotonic() - started, 1),
        "error": result.error.model_dump(mode="json") if result.error else None,
        "findings": len(result.findings), "by_severity": dict(sev),
        "titles": sorted({f.title for f in result.findings})[:40],
        "metadata": {k: v for k, v in result.metadata.items() if not isinstance(v, (dict, list))},
    }, indent=1, default=str))


def run(name: str, adapter_id: str, tgt: ScanTarget, config: dict, adapter=None, cancel_after: float | None = None) -> None:
    adapter = adapter or registry.get(adapter_id)
    token = CancelToken()
    if cancel_after is not None:
        threading.Timer(cancel_after, lambda: token.cancel("cancel requested by user (live check)")).start()
    started = time.monotonic()
    with active(token):
        result = adapter.run(uuid.uuid4(), tgt, config)
    report(name, result, started)


def main() -> None:
    check = sys.argv[1]
    if check == "nmap":
        run(check, "nmap-discovery", target(AssetType.IP_ADDRESS, "10.250.250.20"), profile_config("network-discovery"))
    elif check == "nmap-unreachable":
        run(check, "nmap-discovery", target(AssetType.IP_ADDRESS, "10.250.250.99"), profile_config("network-discovery"))
    elif check == "nmap-cancel":
        cfg = {**profile_config("network-discovery"), "port_set": "top-1000"}
        run(check, "nmap-discovery", target(AssetType.NETWORK_RANGE, "10.250.250.0/24"), cfg, cancel_after=4.0)
    elif check == "nuclei":
        run(check, "nuclei-api", target(AssetType.API, "http://10.250.250.10/api/"), profile_config("api-passive"))
    elif check == "openapi":
        from app.scanners.api.openapi_checks import OpenApiChecksAdapter
        content = json.dumps(LAB_SPEC)
        loader = lambda _aid: {"version": 1, "content_sha256": hashlib.sha256(content.encode()).hexdigest(), "content": content}  # noqa: E731
        run(check, "openapi-checks", target(AssetType.API, "http://10.250.250.10/api/"), profile_config("api-openapi-checks"),
            adapter=OpenApiChecksAdapter(loader=loader))
    elif check == "zap":
        run(check, "zap-baseline", target(AssetType.WEB_APPLICATION, "http://10.250.250.10/"), profile_config("web-passive"))
    elif check == "mobsf":
        from app.scanners.mobile.mobsf import MobsfStaticAdapter
        data = open(sys.argv[2], "rb").read()
        sha, md5 = hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()
        adapter = MobsfStaticAdapter(loader=lambda _id: (data, sha, md5, "vapt360-lab.apk"))
        run(check, "mobsf-static", target(AssetType.MOBILE_APPLICATION, "com.example.vapt360.lab", platform="android",
                                          artifact_id=str(uuid.uuid4())), profile_config("mobile-static"), adapter=adapter)
    else:
        raise SystemExit(f"unknown check {check}")


if __name__ == "__main__":
    main()
