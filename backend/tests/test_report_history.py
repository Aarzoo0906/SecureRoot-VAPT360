"""Persisted reports (2026-11-23): history, download by id, viewers, tenants, retention."""
import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.enums import UserRole
from app.models.report import Report
from app.reports import renderer
from tests.conftest import _login
from tests.test_findings_api import seeded  # noqa: F401  (fixture)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_reports import generate, text_of

pytestmark = pytest.mark.skipif(not renderer.renderer_available(), reason="WeasyPrint native libraries not installed")
API = "/api/v1"


def test_generated_report_is_stored_and_downloadable(client, db, seeded, project_a, analyst_headers, viewer_headers):  # noqa: F811
    r = generate(client, project_a, analyst_headers)
    assert r.status_code == 200
    ref = r.headers["X-Report-Id"]
    row = db.scalar(select(Report).where(Report.reference == ref))
    assert row.status == "completed" and row.sha256 == hashlib.sha256(r.content).hexdigest()
    assert row.organization_id == project_a.organization_id and row.size_bytes == len(r.content)
    hist = client.get(f"{API}/projects/{project_a.id}/reports", headers=viewer_headers)
    assert hist.status_code == 200 and [h["reference"] for h in hist.json()] == [ref]
    assert "content" not in hist.json()[0]                          # never the bytes
    d = client.get(f"{API}/reports/{row.id}/download", headers=viewer_headers)      # viewers may download
    assert d.status_code == 200 and d.content == r.content and d.headers["content-type"] == "application/pdf"
    assert db.scalar(select(AuditEvent).where(AuditEvent.event_type == "report.downloaded")).metadata_["report_id"] == ref
    meta = client.get(f"{API}/reports/{row.id}", headers=viewer_headers).json()
    assert meta["finding_count"] == row.finding_count and meta["status"] == "completed"


def test_viewer_cannot_generate(client, seeded, project_a, viewer_headers):  # noqa: F811
    assert generate(client, project_a, viewer_headers).status_code == 403


def test_other_organisation_cannot_list_or_download(client, db, seeded, tenant_b, project_a, analyst_headers):  # noqa: F811
    r = generate(client, project_a, analyst_headers)
    row = db.scalar(select(Report).where(Report.reference == r.headers["X-Report-Id"]))
    hb = _login(client, tenant_b["users"][UserRole.ADMIN].email)
    assert client.get(f"{API}/reports/{row.id}", headers=hb).status_code == 404
    assert client.get(f"{API}/reports/{row.id}/download", headers=hb).status_code == 404
    assert client.get(f"{API}/projects/{project_a.id}/reports", headers=hb).status_code == 404
    assert client.get(f"{API}/organization/reports", headers=hb).json() == []


def test_org_admin_lists_organisation_reports_with_filters(client, db, seeded, project_a, analyst_headers, admin_headers):  # noqa: F811
    generate(client, project_a, analyst_headers)
    rows = client.get(f"{API}/organization/reports", headers=admin_headers).json()
    assert len(rows) == 1
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
    assert client.get(f"{API}/organization/reports", params={"generated_from": future}, headers=admin_headers).json() == []
    assert client.get(f"{API}/organization/reports", headers=analyst_headers).status_code == 403


def test_retention_expires_content_but_keeps_history(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    r = generate(client, project_a, analyst_headers)
    row = db.scalar(select(Report).where(Report.reference == r.headers["X-Report-Id"]))
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    assert client.get(f"{API}/reports/{row.id}/download", headers=analyst_headers).status_code == 410
    db.expire_all()
    row = db.get(Report, row.id)
    assert row.status == "expired" and row.content is None
    assert client.get(f"{API}/projects/{project_a.id}/reports", headers=analyst_headers).json()[0]["status"] == "expired"


def test_category_filter_and_organisation_branding(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    web_only = generate(client, project_a, analyst_headers, modules=["web"])
    api_only = generate(client, project_a, analyst_headers, modules=["api"])
    web_text, _ = text_of(web_only.content)
    api_text, _ = text_of(api_only.content)
    assert "Cross Site Scripting" in web_text and "Cross Site Scripting" not in api_text
    assert "HTTP Missing Security Headers" in api_text
    assert "Assessed by" in web_text and "SecureRoot" in web_text
    assert generate(client, project_a, analyst_headers, modules=["public_cloud"]).status_code == 422


def test_purge_retention_cli_dry_run_then_apply(client, db, seeded, project_a, analyst_headers, monkeypatch, capsys):  # noqa: F811
    from app import cli
    r = generate(client, project_a, analyst_headers)
    row = db.scalar(select(Report).where(Report.reference == r.headers["X-Report-Id"]))
    row.expires_at = datetime.now(UTC) - timedelta(days=1)
    db.commit()
    monkeypatch.setattr(cli, "SessionLocal", lambda: _NoClose(db))
    assert cli.main(["purge-retention"]) == 0
    assert "reports past retention: 1" in capsys.readouterr().out
    db.expire_all()
    assert db.get(Report, row.id).status == "completed"            # dry run changed nothing
    assert cli.main(["purge-retention", "--apply"]) == 0
    db.expire_all()
    assert db.get(Report, row.id).status == "expired"


class _NoClose:
    """Use the test session inside `with SessionLocal() as db` without closing it."""
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, *exc):
        return False
