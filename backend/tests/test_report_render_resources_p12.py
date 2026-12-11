"""P1-2 (2026-12-11): PDF rendering never holds a database connection; renders are capped; timeouts are set."""
import threading
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.api.routes import reports as reports_route
from app.models.audit_event import AuditEvent
from app.models.report import Report
from app.reports import renderer
from tests.test_findings_api import seeded  # noqa: F401  (fixture)
from tests.test_reports import generate


def test_render_runs_without_an_open_transaction_and_the_report_is_stored(client, db, seeded, project_a,  # noqa: F811
                                                                         analyst_headers, monkeypatch):
    seen = {}

    def fake_render_pdf(html):
        seen["in_transaction"] = db.in_transaction()
        return b"%PDF-1.7 fake"

    monkeypatch.setattr(renderer, "render_pdf", fake_render_pdf)
    r = generate(client, project_a, analyst_headers)
    assert r.status_code == 200, r.text
    assert seen == {"in_transaction": False}            # the request's session held no transaction while rendering
    ref = r.headers["X-Report-Id"]
    row = db.scalar(select(Report).where(Report.reference == ref))
    assert row is not None and row.size_bytes == len(b"%PDF-1.7 fake")
    assert db.scalar(select(AuditEvent).where(AuditEvent.event_type == "report.generated",
                                              AuditEvent.project_id == project_a.id)) is not None


def test_busy_renderer_answers_503_with_retry_after(client, db, seeded, project_a, analyst_headers,  # noqa: F811
                                                    monkeypatch):
    slots = threading.BoundedSemaphore(1)
    assert slots.acquire(blocking=False)                # someone else is rendering
    monkeypatch.setattr(reports_route, "_RENDER_SLOTS", slots)
    monkeypatch.setattr(reports_route, "get_settings",
                        lambda: SimpleNamespace(report_render_queue_seconds=0, report_retention_days=365))
    monkeypatch.setattr(renderer, "render_pdf", lambda html: pytest.fail("must not render"))
    r = generate(client, project_a, analyst_headers)
    assert r.status_code == 503 and r.headers.get("Retry-After") == "30"
    assert db.scalar(select(Report).where(Report.project_id == project_a.id)) is None   # nothing half-stored
    slots.release()


def test_failed_render_releases_its_slot(client, db, seeded, project_a, analyst_headers, monkeypatch):  # noqa: F811
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(reports_route, "_RENDER_SLOTS", slots)

    def boom(html):
        raise RuntimeError("weasyprint exploded")

    monkeypatch.setattr(renderer, "render_pdf", boom)
    assert generate(client, project_a, analyst_headers).status_code == 500
    assert slots.acquire(blocking=False)                # the slot came back
    slots.release()
