"""Outbound notifications against the database: dispatcher, API, tenant isolation and privileges."""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.db.session import get_db
from app.models.audit_event import AuditEvent
from app.models.enums import Severity, UserRole
from app.models.finding import Finding
from app.models.notification import NotificationChannel, NotificationDelivery
from app.modules import build_default_registry
from app.modules.notifications import channels, service
from app.modules.notifications.dispatcher import dispatch_pending
from app.services import audit_service, finding_service
from tests.conftest import default_org_id
from tests.test_finding_ingestion import finding, make_job, result
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole

TABLES = ("notification_channels", "notification_deliveries")
ALL_EVENTS = ["findings.new", "findings.reopened", "scan.failed", "report.ready", "authorization.changed", "finding.status_changed"]


@pytest.fixture
def flags(monkeypatch, tmp_path):
    s = get_settings()
    for name, value in (("feature_notifications_enabled", True), ("notification_secrets_dir", str(tmp_path)),
                        ("notification_allowed_hosts", "hooks.slack.com"), ("public_app_url", "https://vapt.example.org/")):
        monkeypatch.setattr(s, name, value)
    return s


class Outbox:
    """Stands in for channels.deliver: records notes, optionally fails with a fixed code."""

    def __init__(self, fail: str | None = None) -> None:
        self.sent, self.fail = [], fail

    def __call__(self, *, kind, config, secret_ref, organization_id, note, settings, **_):
        if self.fail:
            raise channels.ChannelError(self.fail)
        self.sent.append((kind, organization_id, note))


def channel(db, org_id, *, name="Sec alerts", kind="slack", events=None, min_severity="high", project_id=None,
            enabled=True, since=None) -> NotificationChannel:
    row = NotificationChannel(organization_id=org_id, name=name, kind=kind, secret_ref=None if kind == "email" else "sec",
                              config={"recipients": ["soc@example.org"]} if kind == "email" else {},
                              events=events or ALL_EVENTS, min_severity=min_severity, project_id=project_id,
                              is_enabled=enabled, active_since=since or datetime.now(UTC) - timedelta(minutes=5))
    db.add(row)
    db.commit()
    return row


def ingest(db, asset, findings):
    """What the worker does after a successful scan: ingest, then record `findings.ingested`."""
    job = make_job(db, asset)
    stats = finding_service.ingest_result(db, job, result(job, findings))
    audit_service.record(db, "findings.ingested", outcome="success", detail=f"{stats.created_count} new",
                         project_id=job.project_id, scan_job_id=job.id, asset_id=asset.id, metadata=stats.as_metadata())
    db.commit()
    return job, stats


def deliveries(db, row) -> list[NotificationDelivery]:
    return list(db.scalars(select(NotificationDelivery).where(NotificationDelivery.channel_id == row.id)
                           .order_by(NotificationDelivery.attempted_at, NotificationDelivery.event_key)))


# --------------------------------------------------------------- dispatcher

def test_new_findings_are_sent_once_and_filtered_by_minimum_severity(db, flags, asset_a):
    row = channel(db, default_org_id(db), min_severity="high")
    ingest(db, asset_a, [finding(asset_a, rule="1", title="SQL injection", severity=Severity.CRITICAL, location="https://a.example.com/1"),
                         finding(asset_a, rule="2", title="Weak TLS", severity=Severity.HIGH, location="https://a.example.com/2"),
                         finding(asset_a, rule="3", title="Missing header", severity=Severity.LOW, location="https://a.example.com/3")])
    outbox = Outbox()
    first = dispatch_pending(db, sender=outbox)
    assert (first.sent, first.failed, first.skipped) == (1, 0, 0)
    kind, org, note = outbox.sent[0]
    assert kind == "slack" and org == default_org_id(db) and note.event_key == "findings.new"
    assert note.subject == "2 new findings" and note.lines[0] == "1 critical, 1 high"
    assert "[CRITICAL] SQL injection" in note.lines and "[HIGH] Weak TLS" in note.lines
    assert not any("Missing header" in line for line in note.lines)            # below the channel's minimum
    assert any(line.startswith("Project: ") for line in note.lines) and any(line.startswith("Asset: ") for line in note.lines)
    assert note.link == "https://vapt.example.org/#/vulnerabilities"
    assert "evidence" not in note.text() and "header absent" not in note.text()   # never the evidence excerpt

    again = dispatch_pending(db, sender=outbox)                                  # idempotent
    assert (again.sent, again.failed, again.skipped) == (0, 0, 0) and len(outbox.sent) == 1
    assert [(d.status, d.event_key, d.error_code) for d in deliveries(db, row)] == [("sent", "findings.new", None)]
    audit = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "notification.sent")).all()
    assert len(audit) == 1 and audit[0].metadata_["channel_id"] == str(row.id) and audit[0].organization_id == row.organization_id


def test_findings_below_the_minimum_are_skipped_not_sent(db, flags, asset_a):
    row = channel(db, default_org_id(db), min_severity="critical")
    ingest(db, asset_a, [finding(asset_a, severity=Severity.MEDIUM)])
    outbox = Outbox()
    out = dispatch_pending(db, sender=outbox)
    assert (out.sent, out.failed, out.skipped) == (0, 0, 1) and outbox.sent == []
    assert [(d.status, d.error_code) for d in deliveries(db, row)] == [("skipped", "below_min_severity")]
    assert db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.event_type.like("notification.%"))) == 0


def test_a_failed_delivery_is_recorded_and_not_retried(db, flags, asset_a):
    row = channel(db, default_org_id(db), min_severity="low")
    ingest(db, asset_a, [finding(asset_a)])
    out = dispatch_pending(db, sender=Outbox(fail="http_500"))
    assert (out.sent, out.failed, out.skipped) == (0, 1, 0)
    assert [(d.status, d.error_code) for d in deliveries(db, row)] == [("failed", "http_500")]
    failed = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "notification.failed")).one()
    assert failed.outcome == "failure" and failed.metadata_["error_code"] == "http_500"
    outbox = Outbox()
    assert dispatch_pending(db, sender=outbox).sent == 0 and outbox.sent == []      # no automatic retry


def test_channels_only_get_events_they_subscribed_to_after_they_were_enabled(db, flags, admin, project_a, project_b):
    org = default_org_id(db)
    audit_service.record(db, "report.generated", outcome="success", detail="PDF report generated", actor=admin, project_id=project_a.id)
    db.commit()
    old = channel(db, org, name="Before", events=["report.ready"], since=datetime.now(UTC) - timedelta(hours=1))
    late = channel(db, org, name="Late", events=["report.ready"], since=datetime.now(UTC) + timedelta(minutes=1))
    scans = channel(db, org, name="Scans only", events=["scan.failed"])
    other_project = channel(db, org, name="Project B", events=["report.ready"], project_id=project_b.id)
    off = channel(db, org, name="Off", events=["report.ready"], enabled=False)
    outbox = Outbox()
    out = dispatch_pending(db, sender=outbox)
    assert (out.sent, out.failed, out.skipped) == (1, 0, 0)
    assert outbox.sent[0][2].subject == "Report generated" and outbox.sent[0][2].link.endswith("/#/reports")
    assert len(deliveries(db, old)) == 1
    assert all(deliveries(db, row) == [] for row in (late, scans, other_project, off))

    # events older than the look-back window are never sent, even to a long-enabled channel
    stale = channel(db, org, name="Stale", events=["report.ready"], since=datetime.now(UTC) - timedelta(days=30))
    later = dispatch_pending(db, now=datetime.now(UTC) + timedelta(hours=25), sender=outbox)
    assert later.sent == 0 and deliveries(db, stale) == []


def test_scan_failures_and_authorisation_changes_are_mapped(db, flags, admin, project_a):
    row = channel(db, default_org_id(db), events=["scan.failed", "authorization.changed"])
    for event in ("execution.failed", "execution.timed_out", "scan_job.failed", "authorization.revoked", "authorization.created"):
        audit_service.record(db, event, outcome="failure", detail=f"detail of {event}", actor=admin, project_id=project_a.id)
    db.commit()
    outbox = Outbox()
    assert dispatch_pending(db, sender=outbox).sent == 4                       # authorization.created is not an event
    subjects = sorted(note.subject for _, _, note in outbox.sent)
    assert subjects == ["Authorisation revoked", "Scan job failed", "Scan job failed", "Scan job failed"]
    assert {d.event_key for d in deliveries(db, row)} == {"scan.failed", "authorization.changed"}


def test_the_dispatcher_never_crosses_organisations(db, flags, asset_a, tenant_b):
    mine = channel(db, default_org_id(db), min_severity="low")
    theirs = channel(db, tenant_b["org"].id, name="B alerts", min_severity="low")
    ingest(db, asset_a, [finding(asset_a, title="Only in organisation A")])
    outbox = Outbox()
    assert dispatch_pending(db, sender=outbox).sent == 1
    assert [org for _, org, _ in outbox.sent] == [default_org_id(db)]
    assert len(deliveries(db, mine)) == 1 and deliveries(db, theirs) == []


def test_delivery_rows_are_unique_per_channel_and_event(db, flags):
    row = channel(db, default_org_id(db))
    event_id = uuid.uuid4()
    db.add(NotificationDelivery(organization_id=row.organization_id, channel_id=row.id, audit_event_id=event_id, event_key="scan.failed", status="sent"))
    db.commit()
    db.add(NotificationDelivery(organization_id=row.organization_id, channel_id=row.id, audit_event_id=event_id, event_key="scan.failed", status="sent"))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


@pytest.mark.parametrize("values", [
    dict(kind="pager", secret_ref="s"), dict(kind="slack", secret_ref=None), dict(kind="slack", secret_ref="https://hooks.slack.com/x"),
    dict(kind="email", secret_ref="s"), dict(kind="slack", secret_ref="s", min_severity="urgent"),
])
def test_database_constraints_mirror_validation(db, flags, values):
    db.add(NotificationChannel(organization_id=default_org_id(db), name="x", events=[], config={}, is_enabled=True, **values))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


# --------------------------------------------------- isolation and privileges

def test_rls_and_grants_on_notification_tables(db, flags, test_engine, tenant_b):
    a, b = channel(db, default_org_id(db)), channel(db, tenant_b["org"].id, name="B alerts")
    with test_engine.connect() as conn:
        for table in TABLES:
            secured, policies = conn.execute(text(
                "SELECT c.relrowsecurity, (SELECT count(*) FROM pg_policies p WHERE p.tablename = c.relname) "
                "FROM pg_class c WHERE c.relname = :t"), {"t": table}).one()
            assert secured and policies == 1, table
            privs = {(r[0], r[1]) for r in conn.execute(text(
                "SELECT grantee, privilege_type FROM information_schema.role_table_grants WHERE table_name = :t "
                "AND grantee IN ('vapt360_app', 'vapt360_worker', 'PUBLIC')"), {"t": table})}
            expected = {"SELECT", "INSERT", "UPDATE", "DELETE"} if table == "notification_channels" else {"SELECT"}
            assert privs == {("vapt360_app", p) for p in expected}, table
    a_id, b_id, org_a = a.id, b.id, a.organization_id
    with AsRole(db, "vapt360_app", org=org_a) as r:
        assert list(r.db.execute(text("SELECT id FROM notification_channels")).scalars()) == [a_id]
        assert r.db.execute(text("UPDATE notification_channels SET name = 'x' WHERE id = :i"), {"i": b_id}).rowcount == 0
        sp = r.db.begin_nested()
        with pytest.raises(DBAPIError):                      # deliveries are written by the dispatcher only
            r.db.execute(text("INSERT INTO notification_deliveries (organization_id, channel_id, audit_event_id, event_key, status) "
                              "VALUES (:o, :c, gen_random_uuid(), 'scan.failed', 'sent')"), {"o": org_a, "c": a_id})
        sp.rollback()
    for scope in ("none", "platform", "worker"):
        with AsRole(db, "vapt360_app", org=org_a, scope=scope) as r:
            assert r.scalar("SELECT count(*) FROM notification_channels") == 0
    with AsRole(db, "vapt360_worker", org=org_a) as r:
        for table in TABLES:
            sp = r.db.begin_nested()
            with pytest.raises(DBAPIError):
                r.db.execute(text(f"SELECT count(*) FROM {table}"))
            sp.rollback()


# ----------------------------------------------------------------------- API

@pytest.fixture
def napi(db, flags):
    from app.modules.notifications.routes import router
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    state = {"user": None}
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: state["user"]
    with TestClient(app) as c:
        c.state = state
        yield c


def as_user(napi, user):
    napi.state["user"] = user
    return napi


URL = "/api/v1/notification-channels"
SLACK = {"name": "Sec alerts", "kind": "slack", "secret_ref": "sec-alerts", "events": ["findings.new", "scan.failed"]}


def test_module_is_registered_and_off_by_default(monkeypatch):
    s = get_settings()
    registry = build_default_registry()
    monkeypatch.setattr(s, "feature_notifications_enabled", False)
    assert "notifications" not in {m.key for m in registry.enabled(s)}
    monkeypatch.setattr(s, "feature_notifications_enabled", True)
    assert "notifications" in {m.key for m in registry.enabled(s)}


def test_channel_administration(napi, db, admin, analyst, viewer, tmp_path):
    for user in (analyst, viewer):
        assert as_user(napi, user).get(URL).status_code == 403
        assert as_user(napi, user).post(URL, json=SLACK).status_code == 403
    api = as_user(napi, admin)
    meta = api.get(f"{URL}/meta").json()
    assert meta["kinds"] == ["email", "slack", "teams", "zoho_cliq", "jira"] and len(meta["events"]) == 6
    assert meta["secrets_configured"] is True and meta["egress_allowlist_empty"] is False

    created = api.post(URL, json=SLACK)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["secret_ref"] == "sec-alerts" and body["secret_available"] is False and body["min_severity"] == "high"
    assert api.post(URL, json=SLACK).status_code == 409                                    # name taken
    assert api.post(URL, json={**SLACK, "name": "x", "secret_ref": "https://hooks.slack.com/services/T/B/X"}).status_code == 422
    assert api.post(URL, json={**SLACK, "name": "x", "url": "https://hooks.slack.com/x"}).status_code == 422
    assert api.post(URL, json={**SLACK, "name": "x", "project_id": str(uuid.uuid4())}).status_code == 404

    folder = tmp_path / str(default_org_id(db))
    folder.mkdir()
    (folder / "sec-alerts.json").write_text(json.dumps({"kind": "slack", "url": "https://hooks.slack.com/services/T/B/SECRETTOKEN"}))
    listed = api.get(URL).json()
    assert len(listed) == 1 and listed[0]["secret_available"] is True
    assert "SECRETTOKEN" not in json.dumps(listed) and str(tmp_path) not in json.dumps(listed)

    cid = body["id"]
    patched = api.patch(f"{URL}/{cid}", json={"is_enabled": False, "min_severity": "critical"})
    assert patched.status_code == 200 and patched.json()["is_enabled"] is False and patched.json()["min_severity"] == "critical"
    assert patched.json()["events"] == ["findings.new", "scan.failed"]                    # untouched
    before = patched.json()["active_since"]
    again = api.patch(f"{URL}/{cid}", json={"is_enabled": True}).json()
    assert again["active_since"] > before                                                  # re-enabling restarts the clock
    assert api.patch(f"{URL}/{cid}", json={"events": ["made.up"]}).status_code == 422
    assert api.patch(f"{URL}/{cid}", json={"secret_ref": None}).status_code == 422
    assert api.patch(f"{URL}/{cid}", json={"kind": "teams"}).status_code == 422           # kind is fixed

    types = [e.event_type for e in db.scalars(select(AuditEvent).where(AuditEvent.event_type.like("notification.channel%"))
                                              .order_by(AuditEvent.occurred_at))]
    assert types == ["notification.channel_created", "notification.channel_updated", "notification.channel_updated"]
    assert api.delete(f"{URL}/{cid}").status_code == 204 and api.get(URL).json() == []
    assert api.delete(f"{URL}/{cid}").status_code == 404


def test_another_organisations_channel_is_not_found(napi, db, admin, tenant_b):
    theirs = channel(db, tenant_b["org"].id, name="B alerts")
    api = as_user(napi, admin)
    assert api.get(URL).json() == []
    for response in (api.patch(f"{URL}/{theirs.id}", json={"is_enabled": False}), api.delete(f"{URL}/{theirs.id}"),
                     api.post(f"{URL}/{theirs.id}/test"), api.get(f"{URL}/{theirs.id}/deliveries")):
        assert response.status_code == 404, response.text
    assert api.post(URL, json={**SLACK, "project_id": str(tenant_b["project"].id)}).status_code == 404
    db.refresh(theirs)
    assert theirs.is_enabled is True
    b_admin = as_user(napi, tenant_b["users"][UserRole.ADMIN])
    assert [c["name"] for c in b_admin.get(URL).json()] == ["B alerts"]


def test_send_test_and_deliveries(napi, db, admin, monkeypatch, asset_a):
    api = as_user(napi, admin)
    cid = api.post(URL, json={**SLACK, "events": ALL_EVENTS, "min_severity": "low"}).json()["id"]
    # No secret file mounted: the real sender fails closed with a fixed code and makes no request.
    failed = api.post(f"{URL}/{cid}/test")
    assert failed.status_code == 200 and failed.json() == {"ok": False, "error_code": "secret_not_found"}
    outbox = Outbox()
    monkeypatch.setattr(service.channels, "deliver", outbox)
    monkeypatch.setattr(service.send_test, "__kwdefaults__", {"sender": outbox})
    ok = api.post(f"{URL}/{cid}/test")
    assert ok.json() == {"ok": True, "error_code": None} and outbox.sent[0][2].event_key == "test"
    tests = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "notification.test_sent").order_by(AuditEvent.occurred_at)).all()
    assert [t.outcome for t in tests] == ["failure", "success"] and tests[0].metadata_["error_code"] == "secret_not_found"

    ingest(db, asset_a, [finding(asset_a)])
    dispatch_pending(db, sender=outbox)
    rows = api.get(f"{URL}/{cid}/deliveries").json()
    assert [(r["event_key"], r["status"], r["error_code"]) for r in rows] == [("findings.new", "sent", None)]


def test_email_channel_reports_whether_smtp_is_configured(napi, admin):
    api = as_user(napi, admin)
    body = api.post(URL, json={"name": "Mail", "kind": "email", "config": {"recipients": ["soc@example.org"]},
                               "events": ["report.ready"]}).json()
    assert body["secret_ref"] is None and body["secret_available"] is api.get(f"{URL}/meta").json()["email_configured"]
