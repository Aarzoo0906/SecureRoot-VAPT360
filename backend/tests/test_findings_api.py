"""Day 14: findings API (list, detail, occurrences, history, status, summary)."""
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.enums import FindingStatus, ScanModule, ScanStatus, Severity
from app.models.scan_job import ScanJob
from app.services import finding_service
from tests.test_finding_ingestion import finding, make_job, result

FINDINGS = "/api/v1/findings"
NOW = datetime.now(UTC)
TOKEN = "Bearer SECRET-API-TOKEN-0123456789abcdef"


@pytest.fixture
def seeded(db, asset_a, asset_a2, asset_b):
    """Three assets across two projects, four findings from two scanners."""
    job_a = make_job(db, asset_a)
    nuclei_job = make_job(db, asset_a, scanner="nuclei-api", module=ScanModule.API)
    job_a2 = make_job(db, asset_a2)
    job_b = make_job(db, asset_b)
    finding_service.ingest_result(db, job_a, result(job_a, [
        finding(asset_a, rule="10020", title="Missing Anti-clickjacking Header", severity=Severity.MEDIUM,
                excerpt="header absent | Authorization: " + TOKEN),
        finding(asset_a, rule="40012", title="Cross Site Scripting (Reflected)", severity=Severity.HIGH, identity_extra="q",
                location="https://a.example.com/search?q=1"),
    ], finished=NOW - timedelta(hours=2)))
    finding_service.ingest_result(db, nuclei_job, result(nuclei_job, [
        finding(asset_a, scanner="nuclei-api", rule="http-missing-security-headers", identity_extra="x-frame-options",
                title="HTTP Missing Security Headers", severity=Severity.INFORMATIONAL, scanner_severity="info",
                location="https://a.example.com/"),
    ], finished=NOW - timedelta(hours=1)))
    finding_service.ingest_result(db, job_a2, result(job_a2, [
        finding(asset_a2, rule="10038", title="CSP Header Not Set", severity=Severity.LOW, location="https://a2.example.com/"),
    ], finished=NOW))
    finding_service.ingest_result(db, job_b, result(job_b, [
        finding(asset_b, rule="10020", title="Project B header", severity=Severity.CRITICAL, location="https://b.example.com/"),
    ], finished=NOW))
    db.commit()
    return {"job_a": job_a, "nuclei_job": nuclei_job}


def items(r):
    assert r.status_code == 200, r.text
    return r.json()["items"]


# --------------------------------------------------------------------------
# Authentication and roles
# --------------------------------------------------------------------------
def test_all_endpoints_require_a_token(client, seeded):
    some = uuid.uuid4()
    for method, path in (("GET", FINDINGS), ("GET", f"{FINDINGS}/summary"), ("GET", f"{FINDINGS}/{some}"),
                         ("GET", f"{FINDINGS}/{some}/occurrences"), ("GET", f"{FINDINGS}/{some}/history"),
                         ("PATCH", f"{FINDINGS}/{some}/status")):
        r = client.request(method, path, json={"status": "confirmed"} if method == "PATCH" else None)
        assert r.status_code == 401, (method, path, r.status_code)


def test_viewer_can_read_but_not_change(client, seeded, viewer_headers, project_a):
    assert client.get(FINDINGS, headers=viewer_headers).status_code == 200
    fid = items(client.get(FINDINGS, headers=viewer_headers, params={"project_id": str(project_a.id)}))[0]["id"]
    assert client.get(f"{FINDINGS}/{fid}", headers=viewer_headers).status_code == 200
    r = client.patch(f"{FINDINGS}/{fid}/status", headers=viewer_headers, json={"status": "confirmed"})
    assert r.status_code == 403


# --------------------------------------------------------------------------
# List, filters, sorting, pagination
# --------------------------------------------------------------------------
def test_list_is_project_scoped_and_filterable(client, seeded, analyst_headers, project_a, project_b, asset_a):
    all_rows = items(client.get(FINDINGS, headers=analyst_headers))
    assert len(all_rows) == 5
    a = items(client.get(FINDINGS, headers=analyst_headers, params={"project_id": str(project_a.id)}))
    assert len(a) == 4 and all(row["project_id"] == str(project_a.id) for row in a)
    b = items(client.get(FINDINGS, headers=analyst_headers, params={"project_id": str(project_b.id)}))
    assert [row["title"] for row in b] == ["Project B header"]
    by_asset = items(client.get(FINDINGS, headers=analyst_headers, params={"asset_id": str(asset_a.id)}))
    assert len(by_asset) == 3 and all(row["asset"]["target"] == asset_a.target for row in by_asset)
    assert [r["severity"] for r in items(client.get(FINDINGS, headers=analyst_headers, params={"severity": ["high", "critical"]}))] in (["critical", "high"], ["high", "critical"])
    assert [r["scanner"] for r in items(client.get(FINDINGS, headers=analyst_headers, params={"scanner": "nuclei-api"}))] == ["nuclei-api"]
    assert items(client.get(FINDINGS, headers=analyst_headers, params={"status": "resolved"})) == []
    assert len(items(client.get(FINDINGS, headers=analyst_headers, params={"status": ["open", "confirmed"]}))) == 5
    assert [r["title"] for r in items(client.get(FINDINGS, headers=analyst_headers, params={"search": "scripting"}))] == ["Cross Site Scripting (Reflected)"]
    assert items(client.get(FINDINGS, headers=analyst_headers, params={"search": "%"})) == []     # wildcard is literal
    assert items(client.get(FINDINGS, headers=analyst_headers, params={"search": "10038"}))[0]["title"] == "CSP Header Not Set"


def test_sorting_and_pagination(client, seeded, analyst_headers):
    by_sev = items(client.get(FINDINGS, headers=analyst_headers, params={"sort": "severity", "order": "asc"}))
    assert [r["severity"] for r in by_sev] == ["critical", "high", "medium", "low", "informational"]
    by_seen = items(client.get(FINDINGS, headers=analyst_headers, params={"sort": "first_seen_at", "order": "asc"}))
    assert by_seen[0]["title"] in ("Missing Anti-clickjacking Header", "Cross Site Scripting (Reflected)")
    page = client.get(FINDINGS, headers=analyst_headers, params={"limit": 2, "offset": 0}).json()
    assert page["total"] == 5 and len(page["items"]) == 2 and page["limit"] == 2 and page["offset"] == 0
    page2 = client.get(FINDINGS, headers=analyst_headers, params={"limit": 2, "offset": 4}).json()
    assert len(page2["items"]) == 1
    assert {r["id"] for r in page["items"]}.isdisjoint({r["id"] for r in page2["items"]})


@pytest.mark.parametrize("params", [
    {"limit": 0}, {"limit": 201}, {"offset": -1}, {"severity": "urgent"}, {"status": "in_review"}, {"sort": "fingerprint"},
    {"order": "sideways"}, {"project_id": "not-a-uuid"}, {"search": ""}, {"search": "x" * 101}, {"scanner": "x" * 101},
])
def test_query_validation(client, seeded, analyst_headers, params):
    assert client.get(FINDINGS, headers=analyst_headers, params=params).status_code == 422


def test_unknown_project_is_404(client, seeded, analyst_headers):
    assert client.get(FINDINGS, headers=analyst_headers, params={"project_id": str(uuid.uuid4())}).status_code == 404
    assert client.get(f"{FINDINGS}/summary", headers=analyst_headers, params={"project_id": str(uuid.uuid4())}).status_code == 404


# --------------------------------------------------------------------------
# Detail, occurrences, history
# --------------------------------------------------------------------------
def test_detail_exposes_safe_fields_only(client, seeded, analyst_headers, project_a, asset_a):
    row = next(r for r in items(client.get(FINDINGS, headers=analyst_headers, params={"asset_id": str(asset_a.id)}))
               if r["scanner_reference"] == "10020")
    r = client.get(f"{FINDINGS}/{row['id']}", headers=analyst_headers)
    assert r.status_code == 200, r.text
    detail = r.json()
    assert detail["asset"] == {"id": str(asset_a.id), "name": asset_a.name, "asset_type": "domain", "target": asset_a.target}
    assert detail["scanner"] == "zap-baseline" and detail["scanner_severity"] == "Medium" and detail["severity"] == "medium"
    assert detail["status"] == "open" and detail["occurrence_count"] == 1 and detail["cwe_id"] == "CWE-1021"
    assert detail["references"] == ["https://owasp.org/x"] and detail["correlated_count"] == 1     # the nuclei x-frame-options finding
    assert detail["evidence_excerpt"].startswith("header absent") and "SECRET-API-TOKEN" not in r.text
    assert len(detail["evidence_sha256"]) == 64 and len(detail["fingerprint"]) == 64
    for forbidden in ("evidence_raw", "request", "response", "curl", "password", "C:\\\\", "/srv/"):
        assert forbidden not in r.text.lower() or forbidden == "request"
    assert client.get(f"{FINDINGS}/{uuid.uuid4()}", headers=analyst_headers).status_code == 404
    assert client.get(f"{FINDINGS}/not-a-uuid", headers=analyst_headers).status_code == 422


def test_occurrences_and_history(client, db, seeded, analyst_headers, asset_a):
    row = next(r for r in items(client.get(FINDINGS, headers=analyst_headers, params={"asset_id": str(asset_a.id)}))
               if r["scanner_reference"] == "10020")
    later = make_job(db, asset_a)
    finding_service.ingest_result(db, later, result(later, [finding(asset_a, rule="10020", excerpt="seen again")], finished=NOW))
    db.commit()
    occ = client.get(f"{FINDINGS}/{row['id']}/occurrences", headers=analyst_headers).json()
    assert occ["total"] == 2 and [o["evidence_excerpt"] for o in occ["items"]][0] == "seen again"   # newest first
    assert all(len(o["evidence_sha256"]) == 64 and o["scan_job_id"] for o in occ["items"])
    assert set(occ["items"][0]["metadata"]) == {"confidence", "severity_source", "scanner_severity", "evidence_items"}
    page = client.get(f"{FINDINGS}/{row['id']}/occurrences", headers=analyst_headers, params={"limit": 1, "offset": 1}).json()
    assert len(page["items"]) == 1 and page["total"] == 2

    history = client.get(f"{FINDINGS}/{row['id']}/history", headers=analyst_headers).json()
    assert [(h["from_status"], h["to_status"], h["changed_by_email"]) for h in history] == [(None, "open", None)]


# --------------------------------------------------------------------------
# Status changes
# --------------------------------------------------------------------------
def test_status_workflow_through_the_api(client, db, seeded, analyst_headers, analyst, asset_a):
    fid = items(client.get(FINDINGS, headers=analyst_headers, params={"asset_id": str(asset_a.id), "search": "clickjacking"}))[0]["id"]
    r = client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "confirmed"})
    assert r.status_code == 200 and r.json()["status"] == "confirmed" and r.json()["status_changed_by_id"] == str(analyst.id)
    # Closing without a reason is refused; with a reason it is recorded.
    assert client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "resolved"}).status_code == 422
    r = client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "resolved", "reason": "Patched in release 4.2"})
    assert r.status_code == 200 and r.json()["resolved_at"] is not None
    # Disallowed transition and bad bodies.
    assert client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "confirmed", "reason": "nope"}).status_code == 422
    assert client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "in_review"}).status_code == 422
    assert client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "open", "extra": 1}).status_code == 422
    # Same status: 200 and no new history row.
    before = len(client.get(f"{FINDINGS}/{fid}/history", headers=analyst_headers).json())
    assert client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "resolved", "reason": "again"}).status_code == 200
    assert len(client.get(f"{FINDINGS}/{fid}/history", headers=analyst_headers).json()) == before
    # Reopen, then accept risk with an expiry.
    assert client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "open"}).status_code == 200
    until = (NOW + timedelta(days=30)).isoformat()
    past = (NOW - timedelta(days=1)).isoformat()
    assert client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers,
                        json={"status": "accepted_risk", "reason": "Compensating control", "risk_accepted_until": past}).status_code == 422
    r = client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers,
                     json={"status": "accepted_risk", "reason": "Compensating control", "risk_accepted_until": until})
    assert r.status_code == 200 and r.json()["risk_accepted_until"] is not None and r.json()["reopened_count"] == 1

    history = client.get(f"{FINDINGS}/{fid}/history", headers=analyst_headers).json()
    assert [h["to_status"] for h in history] == ["open", "confirmed", "resolved", "open", "accepted_risk"]
    assert all(h["changed_by_email"] == analyst.email for h in history[1:])
    audits = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "finding.status_changed")).all()
    assert len(audits) == 4 and all(a.actor_id == analyst.id and a.metadata_["finding_id"] == fid for a in audits)
    assert all("Compensating" not in str(a.metadata_) for a in audits)      # reasons stay in the history table


def test_status_change_of_unknown_finding(client, seeded, admin_headers):
    assert client.patch(f"{FINDINGS}/{uuid.uuid4()}/status", headers=admin_headers, json={"status": "confirmed"}).status_code == 404


# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
def test_summary_counts(client, seeded, analyst_headers, project_a, asset_a):
    everything = client.get(f"{FINDINGS}/summary", headers=analyst_headers).json()
    assert everything["total"] == 5 and everything["project_id"] is None
    assert everything["by_severity"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "informational": 1}
    assert everything["by_status"]["open"] == 5 and everything["by_status"]["resolved"] == 0
    assert everything["scanners"] == {"zap-baseline": 4, "nuclei-api": 1} and everything["assets_affected"] == 3

    fid = items(client.get(FINDINGS, headers=analyst_headers, params={"asset_id": str(asset_a.id), "search": "clickjacking"}))[0]["id"]
    client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "false_positive", "reason": "Header set by CDN"})
    scoped = client.get(f"{FINDINGS}/summary", headers=analyst_headers, params={"project_id": str(project_a.id)}).json()
    assert scoped["total"] == 4 and scoped["by_status"]["false_positive"] == 1 and scoped["by_status"]["open"] == 3
    assert scoped["active_by_severity"]["medium"] == 0 and scoped["by_severity"]["medium"] == 1
    assert scoped["by_severity"]["critical"] == 0 and scoped["last_seen_at"] is not None
    for key in ("title", "location", "evidence"):
        assert key not in str(scoped)


def test_empty_summary(client, analyst_headers):
    s = client.get(f"{FINDINGS}/summary", headers=analyst_headers).json()
    assert s["total"] == 0 and s["assets_affected"] == 0 and s["last_seen_at"] is None and s["scanners"] == {}


# --------------------------------------------------------------------------
# Stored location safety (fix 1) as seen through the API
# --------------------------------------------------------------------------
def test_unsafe_url_parts_never_reach_api_responses_or_search(client, db, analyst_headers, asset_a, project_a):
    job = make_job(db, asset_a)
    finding_service.ingest_result(db, job, result(job, [
        finding(asset_a, rule="90001", title="Token in URL",
                location="https://api-user:SECRET-USERINFO@a.example.com/account?token=SECRET-QUERY#SECRET-FRAGMENT"),
    ]))
    db.commit()
    page = client.get(FINDINGS, headers=analyst_headers, params={"project_id": str(project_a.id)})
    assert page.status_code == 200 and "SECRET" not in page.text
    fid = items(page)[0]["id"]
    detail = client.get(f"{FINDINGS}/{fid}", headers=analyst_headers)
    assert detail.status_code == 200 and "SECRET" not in detail.text
    assert detail.json()["location"] == "https://a.example.com/account"
    occurrences = client.get(f"{FINDINGS}/{fid}/occurrences", headers=analyst_headers)
    assert occurrences.status_code == 200 and "SECRET" not in occurrences.text
    # The secret cannot be found by searching for it; the clean path can.
    for needle in ("SECRET", "token=", "SECRET-USERINFO", "SECRET-FRAGMENT"):
        assert items(client.get(FINDINGS, headers=analyst_headers, params={"search": needle})) == []
    assert [i["id"] for i in items(client.get(FINDINGS, headers=analyst_headers, params={"search": "/account"}))] == [fid]


def test_status_endpoint_locks_the_row(client, db, seeded, analyst_headers, project_a):
    """The PATCH handler must take the row lock (fix 2). Source check, like
    the history-immutability test, plus a functional run through it."""
    import inspect
    from app.api.routes import findings as routes
    assert "_get(db, finding_id, for_update=True)" in inspect.getsource(routes.update_status)
    assert ".with_for_update()" in inspect.getsource(routes._get)
    fid = items(client.get(FINDINGS, headers=analyst_headers, params={"project_id": str(project_a.id)}))[0]["id"]
    r = client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "confirmed"})
    assert r.status_code == 200 and r.json()["status"] == "confirmed" and r.json()["asset"]["id"]
    r = client.patch(f"{FINDINGS}/{fid}/status", headers=analyst_headers, json={"status": "resolved"})
    assert r.status_code == 422                                           # reason still required under the lock
    assert len(client.get(f"{FINDINGS}/{fid}/history", headers=analyst_headers).json()) == 2
