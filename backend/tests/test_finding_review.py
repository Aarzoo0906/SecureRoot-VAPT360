"""Day 24: finding review - comments, evidence read path, stale-safe status
changes, detail context. Builds on the Day 14 `seeded` fixture."""
import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.exc import DataError, IntegrityError

from app.models.audit_event import AuditEvent
from app.models.enums import FindingStatus, Severity
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.services import finding_service
from tests.test_finding_ingestion import finding, make_job, result
from tests.test_findings_api import seeded  # noqa: F401  (fixture)

FINDINGS = "/api/v1/findings"
PLANTED = "Bearer PLANTED-TOKEN-abcdef0123456789"


def _fid(db, project, title=None):
    stmt = select(Finding).where(Finding.project_id == project.id)
    if title:
        stmt = stmt.where(Finding.title == title)
    return db.scalars(stmt.order_by(Finding.title)).first()


def _post(client, fid, body, headers):
    return client.post(f"{FINDINGS}/{fid}/comments", json={"body": body}, headers=headers)


# --------------------------------------------------------------------------
# Comments: authentication and roles
# --------------------------------------------------------------------------
def test_comment_endpoints_require_a_token(client, seeded):  # noqa: F811
    some = uuid.uuid4()
    assert client.get(f"{FINDINGS}/{some}/comments").status_code == 401
    assert client.post(f"{FINDINGS}/{some}/comments", json={"body": "x"}).status_code == 401


def test_viewer_reads_comments_but_cannot_write(client, db, seeded, project_a, analyst_headers, viewer_headers):  # noqa: F811
    f = _fid(db, project_a)
    assert _post(client, f.id, "Reproduced manually on staging.", analyst_headers).status_code == 201
    r = client.get(f"{FINDINGS}/{f.id}/comments", headers=viewer_headers)
    assert r.status_code == 200 and r.json()["total"] == 1
    denied = _post(client, f.id, "viewer note", viewer_headers)
    assert denied.status_code == 403
    assert db.scalar(select(FindingComment).where(FindingComment.body == "viewer note")) is None


def test_analyst_and_admin_can_comment_with_author_and_time(client, db, seeded, project_a, analyst_headers, admin_headers):  # noqa: F811
    f = _fid(db, project_a)
    a = _post(client, f.id, "First observation.", analyst_headers)
    b = _post(client, f.id, "Admin follow-up.", admin_headers)
    assert a.status_code == 201 and b.status_code == 201, (a.text, b.text)
    body = a.json()
    assert body["finding_id"] == str(f.id) and body["author_email"] == "analyst@example.com"
    assert body["author_name"] == "Ana Lyst" and body["created_at"] and body["redacted"] is False
    listed = client.get(f"{FINDINGS}/{f.id}/comments", headers=analyst_headers).json()
    assert [c["body"] for c in listed["items"]] == ["First observation.", "Admin follow-up."]  # oldest first
    assert [c["author_email"] for c in listed["items"]] == ["analyst@example.com", "admin@example.com"]
    detail = client.get(f"{FINDINGS}/{f.id}", headers=analyst_headers).json()
    assert detail["comment_count"] == 2


def test_comment_on_unknown_finding_is_404(client, seeded, analyst_headers):  # noqa: F811
    some = uuid.uuid4()
    assert client.get(f"{FINDINGS}/{some}/comments", headers=analyst_headers).status_code == 404
    assert _post(client, some, "note", analyst_headers).status_code == 404


def test_comments_are_bound_to_their_finding_across_projects(client, db, seeded, project_a, project_b, analyst_headers):  # noqa: F811
    fa, fb = _fid(db, project_a), _fid(db, project_b)
    assert _post(client, fa.id, "note on A", analyst_headers).status_code == 201
    assert _post(client, fb.id, "note on B", analyst_headers).status_code == 201
    a_items = client.get(f"{FINDINGS}/{fa.id}/comments", headers=analyst_headers).json()["items"]
    b_items = client.get(f"{FINDINGS}/{fb.id}/comments", headers=analyst_headers).json()["items"]
    assert [c["body"] for c in a_items] == ["note on A"] and [c["body"] for c in b_items] == ["note on B"]
    assert all(c["finding_id"] == str(fa.id) for c in a_items)


def test_comments_are_append_only(client, db, seeded, project_a, analyst_headers, admin_headers):  # noqa: F811
    f = _fid(db, project_a)
    cid = _post(client, f.id, "original", analyst_headers).json()["id"]
    for method in ("PATCH", "PUT", "DELETE"):
        r = client.request(method, f"{FINDINGS}/{f.id}/comments/{cid}", json={"body": "rewritten"}, headers=admin_headers)
        assert r.status_code in (404, 405), (method, r.status_code)
        r = client.request(method, f"{FINDINGS}/{f.id}/comments", json={"body": "rewritten"}, headers=admin_headers)
        assert r.status_code == 405, (method, r.status_code)
    assert db.get(FindingComment, uuid.UUID(cid)).body == "original"


def test_comment_pagination(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a)
    for i in range(5):
        _post(client, f.id, f"note {i}", analyst_headers)
    page = client.get(f"{FINDINGS}/{f.id}/comments", headers=analyst_headers, params={"limit": 2, "offset": 2}).json()
    assert page["total"] == 5 and [c["body"] for c in page["items"]] == ["note 2", "note 3"]
    assert client.get(f"{FINDINGS}/{f.id}/comments", headers=analyst_headers, params={"limit": 500}).status_code == 422


# --------------------------------------------------------------------------
# Comments: validation, rendering safety, redaction, audit
# --------------------------------------------------------------------------
@pytest.mark.parametrize("payload", [
    {"body": ""}, {"body": "   \n\t  "}, {"body": "x" * 4001}, {"body": "x" * 8001},
    {"body": "null\x00byte"}, {"body": "bell\x07char"}, {"body": 42}, {}, {"body": "ok", "author_id": str(uuid.uuid4())},
])
def test_invalid_comments_are_rejected(client, db, seeded, project_a, analyst_headers, payload):  # noqa: F811
    f = _fid(db, project_a)
    r = client.post(f"{FINDINGS}/{f.id}/comments", json=payload, headers=analyst_headers)
    assert r.status_code == 422, r.text
    assert db.scalar(select(FindingComment).where(FindingComment.finding_id == f.id)) is None


def test_comment_text_is_normalised_but_not_reinterpreted(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a)
    raw = "  line one   \r\nline two\r\n\r\n\r\n\r\n\r\n\tindented  "
    assert _post(client, f.id, raw, analyst_headers).json()["body"] == "line one\nline two\n\n\n\tindented"
    html = '<script>alert(1)</script><img src=x onerror="alert(2)">'
    r = _post(client, f.id, html, analyst_headers)
    # Stored and returned as data, verbatim; the UI renders it as text.
    assert r.status_code == 201 and r.json()["body"] == html
    assert r.headers["content-type"].startswith("application/json")
    assert _post(client, f.id, "y" * 4000, analyst_headers).status_code == 201


def test_secrets_in_comments_are_redacted_and_never_audited(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a)
    r = _post(client, f.id, f"retest with Authorization: {PLANTED} and password=hunter2hunter2", analyst_headers)
    assert r.status_code == 201 and r.json()["redacted"] is True
    stored = db.scalar(select(FindingComment).where(FindingComment.finding_id == f.id))
    assert "PLANTED-TOKEN" not in stored.body and "hunter2" not in stored.body and "[REDACTED]" in stored.body
    listed = client.get(f"{FINDINGS}/{f.id}/comments", headers=analyst_headers).text
    assert "PLANTED-TOKEN" not in listed and "hunter2" not in listed
    event = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "finding.comment_added"))
    assert event is not None and event.project_id == f.project_id and event.asset_id == f.asset_id
    assert event.metadata_["finding_id"] == str(f.id) and event.metadata_["redacted"] is True
    flat = str(event.metadata_) + (event.detail or "")
    assert "retest" not in flat and "PLANTED" not in flat


def test_database_enforces_comment_length(db, seeded, project_a, analyst):  # noqa: F811
    f = _fid(db, project_a)
    for bad in ("", "z" * 4001):
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(FindingComment(finding_id=f.id, author_id=analyst.id, body=bad))
                db.flush()


def test_comments_survive_reingestion_and_system_reopen(client, db, seeded, project_a, asset_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a, "Missing Anti-clickjacking Header")
    assert _post(client, f.id, "Fix scheduled for sprint 12.", analyst_headers).status_code == 201
    assert client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers,
                        json={"status": "resolved", "reason": "header added"}).status_code == 200
    job = make_job(db, asset_a)
    finding_service.ingest_result(db, job, result(job, [finding(asset_a, rule="10020", severity=Severity.MEDIUM)]))
    db.commit()
    db.refresh(f)
    assert f.status is FindingStatus.OPEN and f.reopened_count == 1  # reopened by the system, not resolved again
    detail = client.get(f"{FINDINGS}/{f.id}", headers=analyst_headers).json()
    assert detail["comment_count"] == 1 and detail["id"] == str(f.id)


# --------------------------------------------------------------------------
# Evidence read path
# --------------------------------------------------------------------------
def test_detail_carries_evidence_context_and_project(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a, "Missing Anti-clickjacking Header")
    d = client.get(f"{FINDINGS}/{f.id}", headers=analyst_headers).json()
    assert d["project_name"] == project_a.name and d["fingerprint"] == f.fingerprint
    assert d["evidence_seen_at"] and d["evidence_scan_job_id"] == str(seeded["job_a"].id)
    assert d["evidence_sha256"] and len(d["evidence_sha256"]) == 64
    assert "SECRET-API-TOKEN" not in d["evidence_excerpt"]  # redacted at ingestion (Day 14)


def test_evidence_is_redacted_on_read_even_if_stored_raw(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    """A row written by some path other than ingestion must still not leak."""
    f = _fid(db, project_a, "Missing Anti-clickjacking Header")
    occ = db.scalar(select(FindingOccurrence).where(FindingOccurrence.finding_id == f.id))
    occ.evidence_excerpt = f"Authorization: {PLANTED} | aws AKIAABCDEFGHIJKLMNOP"
    occ.metadata_ = {"api_key": "raw-key-value", "param": "q", "nested": "ok"}
    db.commit()
    detail = client.get(f"{FINDINGS}/{f.id}", headers=analyst_headers).text
    occs = client.get(f"{FINDINGS}/{f.id}/occurrences", headers=analyst_headers)
    assert "PLANTED-TOKEN" not in detail and "AKIAABCDEFGHIJKLMNOP" not in detail
    assert "PLANTED-TOKEN" not in occs.text and "raw-key-value" not in occs.text
    meta = occs.json()["items"][0]["metadata"]
    assert "api_key" not in meta and meta["param"] == "q"


def test_evidence_size_is_bounded(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a, "Missing Anti-clickjacking Header")
    occ = db.scalar(select(FindingOccurrence).where(FindingOccurrence.finding_id == f.id))
    # Rejected by the column type (varchar 2000) before the CHECK; either is DB-enforced.
    with pytest.raises((IntegrityError, DataError)):
        with db.begin_nested():
            occ.evidence_excerpt = "e" * 2001
            db.flush()
    db.refresh(occ)
    for item in client.get(f"{FINDINGS}/{f.id}/occurrences", headers=analyst_headers).json()["items"]:
        assert item["evidence_excerpt"] is None or len(item["evidence_excerpt"]) <= 2000


def test_every_occurrence_exposes_its_own_evidence(client, db, seeded, project_a, asset_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a, "Missing Anti-clickjacking Header")
    job2 = make_job(db, asset_a)
    finding_service.ingest_result(db, job2, result(job2, [finding(asset_a, rule="10020", excerpt="second run evidence")]))
    db.commit()
    items = client.get(f"{FINDINGS}/{f.id}/occurrences", headers=analyst_headers).json()["items"]
    assert len(items) == 2 and {i["scan_job_id"] for i in items} == {str(seeded["job_a"].id), str(job2.id)}
    assert all(i["evidence_sha256"] for i in items)
    assert any("second run evidence" in (i["evidence_excerpt"] or "") for i in items)


# --------------------------------------------------------------------------
# Status changes: reasons, history, stale updates
# --------------------------------------------------------------------------
def test_reason_required_for_closing_verdicts(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a)
    for status_ in ("resolved", "accepted_risk", "false_positive"):
        r = client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers, json={"status": status_})
        assert r.status_code == 422, status_
    assert client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers,
                        json={"status": "false_positive", "reason": "no"}).status_code == 422  # < 3 chars


def test_disallowed_transition_rejected(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a)
    assert client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers,
                        json={"status": "resolved", "reason": "patched"}).status_code == 200
    r = client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers, json={"status": "confirmed"})
    assert r.status_code == 422  # resolved -> confirmed is not in the table


def test_history_records_actor_time_and_reason(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a)
    client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers, json={"status": "confirmed"})
    client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers,
                 json={"status": "accepted_risk", "reason": "compensating WAF rule"})
    history = client.get(f"{FINDINGS}/{f.id}/history", headers=analyst_headers).json()
    assert [(h["from_status"], h["to_status"]) for h in history][-2:] == [("open", "confirmed"), ("confirmed", "accepted_risk")]
    assert history[-1]["changed_by_email"] == "analyst@example.com" and history[-1]["reason"] == "compensating WAF rule"
    assert history[-1]["changed_at"]


def test_stale_update_is_refused_with_409(client, db, seeded, project_a, analyst_headers, admin_headers):  # noqa: F811
    f = _fid(db, project_a)
    # Both analysts loaded the finding while it was open.
    first = client.patch(f"{FINDINGS}/{f.id}/status", headers=admin_headers,
                         json={"status": "in_progress", "expected_status": "open"})
    assert first.status_code == 200
    before = db.scalars(select(FindingStatusChange).where(FindingStatusChange.finding_id == f.id)).all()
    second = client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers,
                          json={"status": "confirmed", "expected_status": "open"})
    assert second.status_code == 409 and "in_progress" in second.json()["detail"]
    after = db.scalars(select(FindingStatusChange).where(FindingStatusChange.finding_id == f.id)).all()
    assert len(after) == len(before)
    db.refresh(f)
    assert f.status is FindingStatus.IN_PROGRESS
    ok = client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers,
                      json={"status": "confirmed", "expected_status": "in_progress"})
    assert ok.status_code == 200 and ok.json()["status"] == "confirmed"


def test_stale_check_also_blocks_a_duplicate_of_an_already_applied_change(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    f = _fid(db, project_a)
    body = {"status": "resolved", "reason": "patched in 2.4", "expected_status": "open"}
    assert client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers, json=body).status_code == 200
    assert client.patch(f"{FINDINGS}/{f.id}/status", headers=analyst_headers, json=body).status_code == 409


def test_viewer_cannot_change_status_even_with_expected_status(client, db, seeded, project_a, viewer_headers):  # noqa: F811
    f = _fid(db, project_a)
    r = client.patch(f"{FINDINGS}/{f.id}/status", headers=viewer_headers, json={"status": "confirmed", "expected_status": "open"})
    assert r.status_code == 403
