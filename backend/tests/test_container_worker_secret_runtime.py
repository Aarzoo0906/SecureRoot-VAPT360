"""SEC-1 worker runtime (integration plan P3): the real ScanWorker, in-process, against the test database.

* registry_auth* values stored on the image asset are ignored: the adapter receives only the values of the
  organisation's server-side registry record;
* forced adapter failures (credential refused by the registry, Syft failure) never put the credential into the job
  row, the audit events or the logs.
Secrets are synthetic, written under pytest's tmp_path; no registry is contacted (FakeRegistry / FakeSyft).
Database-backed (the conftest transaction is rolled back).
"""
from __future__ import annotations

import base64
import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.enums import ScanStatus
from tests.test_container_scanning import _approved_image_job, flags, image, registry  # noqa: F401  (fixtures)
from tests.test_container_registry_client import FakeRegistry, FakeSyft, _settings

FORGED = {"registry_auth": "secret_ref", "registry_auth_ref": "stolen-ref",
          "registry_auth_org": str(uuid.UUID("bbbbbbbb-0000-4000-8000-00000000000b")), "registry_auth_host": "evil.example"}


class SecretRegistry(FakeRegistry):
    """Accepts Basic auth only with the given synthetic password."""

    def __init__(self, password: str, **kw):
        super().__init__(auth="basic", **kw)
        self.password = password

    def _authorized(self, request: httpx.Request) -> bool:
        return request.headers.get("authorization", "") == "Basic " + base64.b64encode(f"bot:{self.password}".encode()).decode()


def _adapters(tmp_path, reg, syft, secrets_dir=None):
    from app.scanners.container.syft_image import SyftImageAdapter
    from app.scanners.registry import AdapterRegistry
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    extra = {"container_registry_secrets_dir": str(secrets_dir)} if secrets_dir else {}
    adapter = SyftImageAdapter(syft, transport=httpx.MockTransport(reg.handler), settings=_settings(work, **extra))
    seen = []
    original = adapter.run

    def spy(job_id, target, config):
        seen.append(dict(target.attributes))
        return original(job_id, target, config)

    adapter.run = spy
    adapters = AdapterRegistry()
    adapters.register(adapter)
    return adapters, seen


def _write_secret(base, org, ref, password):
    d = base / str(org)
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{ref}.json").write_text(json.dumps({"username": "bot", "password": password, "registry": "ghcr.io"}))


def _leaks(db, job, secret, caplog) -> list[str]:
    where = []
    db.refresh(job)
    if secret in json.dumps({"error": job.error_message, "config": job.config, "outcome": job.outcome}, default=str):
        where.append("job row")
    for e in db.scalars(select(AuditEvent).where(AuditEvent.scan_job_id == job.id)):
        if secret in json.dumps({"detail": e.detail, "metadata": e.metadata_}, default=str):
            where.append(f"audit {e.event_type}")
    if secret in caplog.text:
        where.append("logs")
    return where


def test_p3_forged_registry_auth_on_the_asset_is_replaced_by_the_registry_record(db, flags, image, registry, admin,
                                                                                 authorization, tmp_path):
    from tests.test_worker import make_worker
    image.attributes = dict(FORGED)
    db.commit()
    job = _approved_image_job(db, image, admin, authorization)
    reg, syft = FakeRegistry(), FakeSyft()
    adapters, seen = _adapters(tmp_path, reg, syft)
    done = make_worker(db, registry=adapters).run_once(db)
    assert done.id == job.id and done.status is ScanStatus.COMPLETED, done.error_message
    (attrs,) = seen
    assert {k: attrs[k] for k in FORGED} == {"registry_auth": "anonymous", "registry_auth_ref": "",
                                            "registry_auth_org": str(registry.organization_id), "registry_auth_host": "ghcr.io"}
    assert all(r.url.host == "ghcr.io" for r in reg.requests)                        # never the forged host


@pytest.mark.parametrize("scenario", ["registry_refuses_credential", "syft_fails_after_authenticated_pull"])
def test_p3_adapter_failures_never_expose_the_credential(db, flags, image, registry, admin, authorization, tmp_path,
                                                         caplog, scenario):
    from tests.test_worker import make_worker
    caplog.set_level("DEBUG")
    secret = f"SYNTHETIC-{uuid.uuid4().hex}"
    secrets_dir = tmp_path / "secrets"
    _write_secret(secrets_dir, registry.organization_id, "ghcr-acme", secret)
    registry.auth_mode, registry.credential_ref = "secret_ref", "ghcr-acme"
    image.attributes = dict(FORGED)
    db.commit()
    job = _approved_image_job(db, image, admin, authorization)
    if scenario == "registry_refuses_credential":
        reg, syft = SecretRegistry(password="something-else"), FakeSyft()
    else:
        reg, syft = SecretRegistry(password=secret), FakeSyft(exit_code=2)
    adapters, seen = _adapters(tmp_path, reg, syft, secrets_dir=secrets_dir)
    done = make_worker(db, registry=adapters).run_once(db)
    assert done.id == job.id and done.status is ScanStatus.FAILED, (done.status, done.error_message)
    (attrs,) = seen
    assert (attrs["registry_auth"], attrs["registry_auth_ref"], attrs["registry_auth_org"], attrs["registry_auth_host"]) == (
        "secret_ref", "ghcr-acme", str(registry.organization_id), "ghcr.io")
    if scenario == "registry_refuses_credential":
        assert [c["args"] for c in syft.calls] in ([], [["version"]])                # nothing scanned; at most the version probe
    else:
        assert syft.calls and all(secret not in json.dumps(c, default=str) for c in syft.calls)   # never passed to Syft
    assert _leaks(db, done, secret, caplog) == []
