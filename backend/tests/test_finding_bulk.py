"""Bulk triage, category/CWE filters, project-scoped correlation (2026-11-23)."""
import uuid

from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.enums import FindingStatus, UserRole
from app.models.finding import Finding
from tests.conftest import _login
from tests.test_findings_api import seeded  # noqa: F401  (fixture)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

F = "/api/v1/findings"


def _ids(db, project):
    return [f.id for f in db.scalars(select(Finding).where(Finding.project_id == project.id).order_by(Finding.title))]


def test_bulk_confirm_with_audit(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    ids = _ids(db, project_a)
    r = client.post(f"{F}/bulk-status", json={"finding_ids": [str(i) for i in ids], "status": "confirmed"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["changed"] == len(ids) and body["failed"] == 0
    db.expire_all()
    assert all(db.get(Finding, i).status is FindingStatus.CONFIRMED for i in ids)
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == "finding.status_changed")))
    assert len(events) == len(ids) and all(e.metadata_.get("bulk") for e in events)


def test_bulk_closing_verdict_needs_a_reason_per_item(client, db, seeded, project_a, analyst_headers):  # noqa: F811
    ids = _ids(db, project_a)[:2]
    r = client.post(f"{F}/bulk-status", json={"finding_ids": [str(i) for i in ids], "status": "false_positive"},
                    headers=analyst_headers).json()
    assert r["changed"] == 0 and r["failed"] == 2 and all(not x["ok"] for x in r["results"])
    r = client.post(f"{F}/bulk-status", json={"finding_ids": [str(i) for i in ids], "status": "false_positive",
                                              "reason": "Lab target, expected header absence"}, headers=analyst_headers).json()
    assert r["changed"] == 2


def test_bulk_mixed_access_reports_not_found_and_changes_nothing_else(client, db, seeded, tenant_b, project_a, analyst_headers):  # noqa: F811
    mine = _ids(db, project_a)[0]
    theirs = tenant_b["finding"].id
    r = client.post(f"{F}/bulk-status", json={"finding_ids": [str(mine), str(theirs), str(uuid.uuid4())], "status": "in_progress"},
                    headers=analyst_headers).json()
    by_id = {x["id"]: x for x in r["results"]}
    assert by_id[str(mine)]["ok"] and not by_id[str(theirs)]["ok"] and by_id[str(theirs)]["error"] == "Finding not found"
    db.expire_all()
    assert db.get(Finding, theirs).status is FindingStatus.OPEN


def test_viewer_cannot_bulk_triage_and_limits(client, db, seeded, project_a, viewer_headers, analyst_headers):  # noqa: F811
    ids = [str(i) for i in _ids(db, project_a)]
    assert client.post(f"{F}/bulk-status", json={"finding_ids": ids, "status": "confirmed"}, headers=viewer_headers).status_code == 403
    too_many = [str(uuid.uuid4()) for _ in range(201)]
    assert client.post(f"{F}/bulk-status", json={"finding_ids": too_many, "status": "confirmed"},
                       headers=analyst_headers).status_code == 422


def test_category_and_cwe_filters(client, seeded, analyst_headers):  # noqa: F811
    api = client.get(F, params={"module": "api", "limit": 200}, headers=analyst_headers).json()
    assert api["total"] == 1 and api["items"][0]["scanner"] == "nuclei-api"
    web = client.get(F, params={"module": "web", "limit": 200}, headers=analyst_headers).json()
    assert web["total"] == 4
    cwe = client.get(F, params={"cwe_id": "CWE-1021", "limit": 200}, headers=analyst_headers).json()
    assert cwe["total"] >= 1 and all(i["cwe_id"] == "CWE-1021" for i in cwe["items"])
    assert client.get(F, params={"cwe_id": "1021"}, headers=analyst_headers).status_code == 422
    for retired in ("public_cloud", "private_cloud"):                 # four categories only
        assert client.get(F, params={"module": retired}, headers=analyst_headers).status_code == 422


def test_correlated_count_stays_inside_the_project(client, db, seeded, tenant_b, project_a, analyst_headers):  # noqa: F811
    mine = db.get(Finding, _ids(db, project_a)[0])
    theirs = db.get(Finding, tenant_b["finding"].id)
    theirs.correlation_key = mine.correlation_key = "ab" * 32
    db.commit()
    detail = client.get(f"{F}/{mine.id}", headers=analyst_headers).json()
    assert detail["correlated_count"] == 0                     # org B's finding is never counted
