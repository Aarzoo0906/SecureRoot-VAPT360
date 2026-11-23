"""Day 25: project PDF reports (Jinja2 + WeasyPrint).

PDF tests extract the text with pypdf and assert what is (and is not) in the
document. They need WeasyPrint's native libraries; on a host without them the
rendering tests are skipped with an explicit reason (none are skipped where
the dependency is installed - see the Day 25 report).
"""
import io
import os
import pathlib
import re
import socket
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import FindingStatus, ScanStatus, Severity
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.finding_occurrence import FindingOccurrence
from app.reports import context as report_context
from app.reports import renderer
from app.services import finding_service
from tests.test_finding_ingestion import finding, make_job, result
from tests.test_findings_api import seeded  # noqa: F401  (fixture)

pypdf = pytest.importorskip("pypdf")
needs_pdf = pytest.mark.skipif(not renderer.renderer_available(), reason="WeasyPrint native libraries (Pango) not installed")

PROJECTS = "/api/v1/projects"
RAW_SECRET = "Bearer RAWSECRET-0123456789abcdefXYZ"


def pdf_url(project):
    return f"{PROJECTS}/{project.id}/reports/pdf"


def preview_url(project):
    return f"{PROJECTS}/{project.id}/reports/preview"


def text_of(pdf_bytes: bytes) -> tuple[str, int]:
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    return "\n".join(page.extract_text() or "" for page in reader.pages), len(reader.pages)


def flat(text: str) -> str:
    """PDF text extraction breaks lines; compare on single-spaced text."""
    return " ".join(text.split())


@pytest.fixture
def no_network(monkeypatch):
    """Any socket connection during the test is a failure."""
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted during report generation")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def generate(client, project, headers, **body):
    r = client.post(pdf_url(project), json=body, headers=headers)
    # Opt-in visual inspection: REPORT_DEBUG_DIR=<dir> saves every generated PDF.
    debug_dir = os.environ.get("REPORT_DEBUG_DIR")
    if debug_dir and r.status_code == 200:
        name = os.environ.get("PYTEST_CURRENT_TEST", "report").split("::")[-1].split(" ")[0]
        (pathlib.Path(debug_dir) / f"{name}-{len(os.listdir(debug_dir))}.pdf").write_bytes(r.content)
    return r


# --------------------------------------------------------------------------
# Access control and validation (no rendering needed)
# --------------------------------------------------------------------------
def test_report_endpoints_require_a_token(client, seeded, project_a):  # noqa: F811
    assert client.post(pdf_url(project_a), json={}).status_code == 401
    assert client.post(preview_url(project_a), json={}).status_code == 401


def test_viewer_cannot_generate_or_preview(client, seeded, project_a, viewer_headers):  # noqa: F811
    assert client.post(pdf_url(project_a), json={}, headers=viewer_headers).status_code == 403
    assert client.post(preview_url(project_a), json={}, headers=viewer_headers).status_code == 403


def test_unknown_and_malformed_project(client, seeded, analyst_headers):  # noqa: F811
    assert client.post(f"{PROJECTS}/{uuid.uuid4()}/reports/pdf", json={}, headers=analyst_headers).status_code == 404
    assert client.post(f"{PROJECTS}/{uuid.uuid4()}/reports/preview", json={}, headers=analyst_headers).status_code == 404
    assert client.post(f"{PROJECTS}/not-a-uuid/reports/pdf", json={}, headers=analyst_headers).status_code == 422


@pytest.mark.parametrize("body", [
    {"severities": ["catastrophic"]}, {"severities": []}, {"statuses": ["reopened"]}, {"statuses": []},
    {"detected_from": "2026-11-10", "detected_to": "2026-11-01"}, {"detected_from": "yesterday"},
    {"classification": "Top Secret"}, {"include_evidence": "maybe"}, {"project_id": str(uuid.uuid4())},
    {"asset_ids": []}, {"asset_ids": ["nope"]}, {"asset_ids": [str(uuid.uuid4()) for _ in range(201)]},
])
def test_invalid_filters_are_rejected(client, seeded, project_a, analyst_headers, body):  # noqa: F811
    assert client.post(pdf_url(project_a), json=body, headers=analyst_headers).status_code == 422
    assert client.post(preview_url(project_a), json=body, headers=analyst_headers).status_code == 422


def test_assets_from_another_project_are_refused_without_detail(client, seeded, project_a, asset_b, analyst_headers):  # noqa: F811
    for url in (pdf_url(project_a), preview_url(project_a)):
        r = client.post(url, json={"asset_ids": [str(asset_b.id)]}, headers=analyst_headers)
        assert r.status_code == 422
        assert str(asset_b.id) not in r.text and "do not belong to this project" in r.json()["detail"]
    r = client.post(pdf_url(project_a), json={"asset_ids": [str(uuid.uuid4())]}, headers=analyst_headers)
    assert r.status_code == 422  # unknown id: same answer as another project's id


def test_preview_counts_match_the_findings_api(client, seeded, project_a, analyst_headers):  # noqa: F811
    p = client.post(preview_url(project_a), json={}, headers=analyst_headers).json()
    listed = client.get("/api/v1/findings", headers=analyst_headers, params={"project_id": str(project_a.id), "limit": 200}).json()
    assert p["finding_count"] == listed["total"] == 4
    assert p["by_severity"]["high"] == 1 and p["by_severity"]["critical"] == 0  # project B's critical is not counted
    assert p["assets_in_project"] == 2 and p["assets_selected"] == 2 and p["too_large"] is False
    only_high = client.post(preview_url(project_a), json={"severities": ["high"]}, headers=analyst_headers).json()
    assert only_high["finding_count"] == 1


def test_report_too_large_is_refused_with_guidance(client, seeded, project_a, analyst_headers, monkeypatch):  # noqa: F811
    monkeypatch.setattr(report_context, "MAX_REPORT_FINDINGS", 2)
    assert client.post(preview_url(project_a), json={}, headers=analyst_headers).json()["too_large"] is True
    r = client.post(pdf_url(project_a), json={}, headers=analyst_headers)
    assert r.status_code == 422 and "Narrow" in r.json()["detail"]


def test_report_text_budget_is_enforced(client, seeded, project_a, analyst_headers, monkeypatch):  # noqa: F811
    monkeypatch.setattr(report_context, "MAX_REPORT_TEXT_CHARS", 50)
    r = client.post(pdf_url(project_a), json={}, headers=analyst_headers)
    assert r.status_code == 422 and "Exclude evidence or comments" in r.json()["detail"]


def test_rendering_failure_is_generic(client, seeded, project_a, analyst_headers, monkeypatch):  # noqa: F811
    def boom(html):
        raise RuntimeError(r"template exploded at C:\internal\path\report.html.j2")
    monkeypatch.setattr(renderer, "render_pdf", boom)
    r = client.post(pdf_url(project_a), json={}, headers=analyst_headers)
    assert r.status_code == 500
    assert "internal" not in r.text and "exploded" not in r.text and "Traceback" not in r.text
    assert re.search(r"reference VAPT-\d{8}-[0-9A-F]{6}", r.json()["detail"])


def test_renderer_unavailable_is_503(client, seeded, project_a, analyst_headers, monkeypatch):  # noqa: F811
    def unavailable(html):
        raise renderer.RendererUnavailable("PDF rendering is not available on this server")
    monkeypatch.setattr(renderer, "render_pdf", unavailable)
    r = client.post(pdf_url(project_a), json={}, headers=analyst_headers)
    assert r.status_code == 503 and "not available" in r.json()["detail"]


# --------------------------------------------------------------------------
# Context and helpers (no rendering needed)
# --------------------------------------------------------------------------
def test_unknown_severity_and_status_are_not_misclassified():
    assert report_context.severity_meta("bogus") == {"key": "unclassified", "label": "Unclassified"}
    assert report_context.severity_meta(Severity.INFORMATIONAL) == {"key": "informational", "label": "Informational"}
    assert report_context.severity_meta("high")["label"] == "High"
    assert report_context.status_label("reopened") == "Unknown status"
    assert report_context.status_label(FindingStatus.OPEN) == "New"


def test_clean_redacts_strips_and_bounds():
    assert report_context.clean(None, 10) is None
    assert report_context.clean("", 10) == ""
    out = report_context.clean(f"x\x00y Authorization: {RAW_SECRET} password=hunter22", 500)
    assert "RAWSECRET" not in out and "hunter22" not in out and "\x00" not in out and "[REDACTED]" in out
    long = report_context.clean("a" * 5000, 100)
    assert len(long) <= 100 and long.endswith("[truncated]")


@pytest.mark.parametrize("client_name,project_name", [
    ("../../etc/passwd", "proj\\..\\x"), ('Acme "Corp"\r\nX-Injected: 1', "Ünïcode / 漏洞"), ("", ""), ("A" * 300, "B" * 300),
])
def test_safe_filename(client_name, project_name):
    name = report_context.safe_filename(client_name, project_name, datetime(2026, 11, 13).date())
    assert re.fullmatch(r"VAPT360-Report-[A-Za-z0-9-]+-[A-Za-z0-9-]+-20261113\.pdf", name), name
    assert len(name) <= 130 and "/" not in name and "\\" not in name and ".." not in name


def test_html_is_autoescaped_and_external_urls_refused(db, seeded, project_a, analyst, monkeypatch):  # noqa: F811
    f = db.scalars(select(Finding).where(Finding.project_id == project_a.id)).first()
    f.title = '<script>alert(1)</script><img src="http://evil.example/x.png">'
    f.description = "<b>bold?</b> & <a href='javascript:alert(2)'>x</a>"
    db.commit()
    ctx = report_context.build_context(db, project_a.id, report_context.ReportRequest(), generated_by=analyst)
    html = renderer.render_html(ctx)
    assert "<script>alert(1)" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert '<img src="http://evil.example' not in html and "javascript:alert" not in html.replace("&#39;", "'").split("<body")[0]
    assert "<a href='javascript" not in html
    with pytest.raises(renderer.ExternalResourceBlocked):
        renderer.deny_all_urls("http://evil.example/x.png")


def test_context_is_read_only(db, seeded, project_a, asset_a, analyst):  # noqa: F811
    before = (db.scalar(select(func.count()).select_from(Finding)), asset_a.is_in_scope,
              db.scalar(select(func.count()).select_from(AuditEvent)))
    report_context.build_context(db, project_a.id, report_context.ReportRequest(), generated_by=analyst)
    report_context.preview(db, project_a.id, report_context.ReportRequest())
    db.refresh(asset_a)
    after = (db.scalar(select(func.count()).select_from(Finding)), asset_a.is_in_scope,
             db.scalar(select(func.count()).select_from(AuditEvent)))
    assert before == after


# --------------------------------------------------------------------------
# Rendered PDFs
# --------------------------------------------------------------------------
@needs_pdf
def test_pdf_generated_from_project_records_only(client, db, seeded, project_a, project_b, analyst_headers, no_network):  # noqa: F811
    r = generate(client, project_a, analyst_headers)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf" and r.content.startswith(b"%PDF")
    disposition = r.headers["content-disposition"]
    assert re.fullmatch(r'attachment; filename="VAPT360-Report-[A-Za-z0-9-]+-[A-Za-z0-9-]+-\d{8}\.pdf"', disposition), disposition
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
    text, pages = text_of(r.content)
    t = flat(text)
    # The cover kicker is upper-cased by CSS, so the extracted text is too.
    for expected in ("SecureRoot", "VAPT360", "VULNERABILITY ASSESSMENT REPORT", project_a.name, "CONFIDENTIAL",
                     r.headers["x-report-id"], "Missing Anti-clickjacking Header", "Cross Site Scripting (Reflected)",
                     "CSP Header Not Set", "HTTP Missing Security Headers", "Executive summary", "Remediation summary",
                     "Authorized scope versus assets assessed"):
        assert expected in t, expected
    assert "Project B header" not in t and project_b.name not in t  # never another project's data
    assert re.search(r"Page 2 of \d+", t) and pages >= 4
    event = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "report.generated"))
    assert event.project_id == project_a.id and event.metadata_["finding_count"] == 4
    assert event.metadata_["report_id"] == r.headers["x-report-id"]
    assert "Clickjacking" not in str(event.metadata_)  # counts and ids only


@needs_pdf
def test_admin_can_generate(client, seeded, project_a, admin_headers):  # noqa: F811
    assert generate(client, project_a, admin_headers).status_code == 200


@needs_pdf
def test_filters_are_applied_and_reported(client, db, seeded, project_a, asset_a2, analyst_headers):  # noqa: F811
    t = flat(text_of(generate(client, project_a, analyst_headers, severities=["high"], classification="Restricted").content)[0])
    assert "Cross Site Scripting (Reflected)" in t and "Missing Anti-clickjacking Header" not in t
    assert "RESTRICTED" in t and "Severities High" in t
    t = flat(text_of(generate(client, project_a, analyst_headers, asset_ids=[str(asset_a2.id)]).content)[0])
    assert "CSP Header Not Set" in t and "Cross Site Scripting" not in t and "1 selected asset(s)" in t
    future = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
    t = flat(text_of(generate(client, project_a, analyst_headers, detected_from=future).content)[0])
    assert "No findings match the selected report options" in t and "does not mean the assets are secure" in t


@needs_pdf
def test_status_filter_and_review_section(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    fid = db.scalar(select(Finding.id).where(Finding.project_id == project_a.id, Finding.title == "CSP Header Not Set"))
    client.patch(f"/api/v1/findings/{fid}/status", headers=analyst_headers, json={"status": "false_positive", "reason": "CSP set by CDN edge"})
    client.post(f"/api/v1/findings/{fid}/comments", headers=analyst_headers, json={"body": "Verified at the CDN.\n\nSecond paragraph."})
    t = flat(text_of(generate(client, project_a, analyst_headers).content)[0])
    assert "False positive" in t and "CSP set by CDN edge" in t and "Verified at the CDN." in t and "Second paragraph." in t
    assert "Ana Lyst" in t and "analyst@example.com" not in t  # reviewer name, no account e-mail
    excluded = flat(text_of(generate(client, project_a, analyst_headers,
                                     statuses=["open", "confirmed", "in_progress", "resolved", "accepted_risk"]).content)[0])
    assert "CSP Header Not Set" not in excluded
    quiet = flat(text_of(generate(client, project_a, analyst_headers, include_comments=False, include_status_history=False,
                                  include_evidence=False).content)[0])
    assert "Verified at the CDN." not in quiet and "CSP set by CDN edge" not in quiet and "SHA-256" not in quiet
    assert "Analyst comments: no" in quiet and "Evidence excerpts: no" in quiet


@needs_pdf
def test_secrets_are_redacted_everywhere(client, db, seeded, project_a, analyst, analyst_headers):  # noqa: F811
    f = db.scalars(select(Finding).where(Finding.project_id == project_a.id, Finding.title == "Missing Anti-clickjacking Header")).first()
    occ = db.scalars(select(FindingOccurrence).where(FindingOccurrence.finding_id == f.id)).first()
    # Written around ingestion on purpose: the report must not trust stored text.
    occ.evidence_excerpt = f"GET /admin | Authorization: {RAW_SECRET} | Cookie: session=abcdef123456"
    f.description = "Leaks password=SuperSecret123 and AKIAABCDEFGHIJKLMNOP"
    db.add(FindingComment(finding_id=f.id, author_id=analyst.id, body=f"token {RAW_SECRET}", created_at=datetime.now(UTC)))
    db.commit()
    t = flat(text_of(generate(client, project_a, analyst_headers).content)[0])
    for leaked in ("RAWSECRET", "SuperSecret123", "AKIAABCDEFGHIJKLMNOP", "abcdef123456", "SECRET-API-TOKEN"):
        assert leaked not in t, leaked
    assert "[REDACTED]" in t


@needs_pdf
def test_missing_metadata_is_labelled_not_invented(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = db.scalars(select(Finding).where(Finding.project_id == project_a.id, Finding.title == "CSP Header Not Set")).first()
    f.description, f.remediation, f.cwe_id, f.cve_ids, f.cvss_score = None, None, None, [], None
    db.commit()
    t = flat(text_of(generate(client, project_a, analyst_headers, severities=["low"]).content)[0])
    assert "CSP Header Not Set" in t and "Not provided by the scanner" in t
    assert "No remediation guidance was supplied by the scanner." in t and "CVE-" not in t


@needs_pdf
def test_empty_project_report(client, db, project_b, asset_b, analyst_headers):  # noqa: F811
    r = generate(client, project_b, analyst_headers)
    assert r.status_code == 200
    t = flat(text_of(r.content)[0])
    assert "No findings match the selected report options" in t and "does not mean the assets are secure" in t
    assert asset_b.name in t and "Not assessed" in t  # registered, but no completed scan


@needs_pdf
def test_project_without_assets_report(client, db, project_b, analyst_headers):  # noqa: F811
    t = flat(text_of(generate(client, project_b, analyst_headers).content)[0])
    assert "No assets are registered for this project." in t


@needs_pdf
def test_long_unicode_and_hostile_content_paginates(client, db, asset_a, project_a, analyst_headers, no_network):  # noqa: F811
    job = make_job(db, asset_a)
    long_desc = ("Paragraph one with a very long unbroken token " + "A" * 400 + ".\n\n") * 6
    many = [finding(asset_a, rule=f"R{i:03d}", title=f"Überprüfung {i} — 漏洞 нашли नमस्ते <i>{i}</i>",
                    severity=[Severity.HIGH, Severity.MEDIUM, Severity.LOW][i % 3], description=long_desc,
                    location="https://a.example.com/" + "x" * 300, excerpt="E" * 1990)
            for i in range(40)]
    finding_service.ingest_result(db, job, result(job, many))
    job.status = ScanStatus.COMPLETED
    job.started_at, job.finished_at = datetime.now(UTC) - timedelta(minutes=5), datetime.now(UTC)
    db.commit()
    r = generate(client, project_a, analyst_headers)
    assert r.status_code == 200
    text, pages = text_of(r.content)
    t = flat(text)
    assert pages >= 20, pages
    assert "Überprüfung 7 — 漏洞 нашли नमस्ते" in t and "<i>7</i>" in t  # unicode kept, markup shown as text
    assert f"Page {pages} of {pages}" in t
    preview = client.post(preview_url(project_a), json={}, headers=analyst_headers).json()
    assert preview["assets_assessed"] == 1 and preview["completed_scan_jobs"] == 1 and preview["scan_period_start"]
