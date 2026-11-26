"""Day 26: scan history, safe reruns and assessment comparison."""
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import AssetType, FindingStatus, ScanModule, ScanStatus, ScopeDecision, Severity
from app.models.finding import Finding
from app.models.finding_status_change import FindingStatusChange
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.schemas.api_specification import SpecificationImportRequest
from app.schemas.scope import ScopeEntryCreate
from app.services import audit_service, finding_lifecycle, finding_service, openapi_service, scan_profile_service, scope_service
from tests.test_finding_ingestion import finding, result

NOW = datetime.now(UTC)
SECRET = "Bearer HISTSECRET-0123456789abcdef"


def jobs_url(project):
    return f"/api/v1/projects/{project.id}/scan-jobs"


def compare_url(project, job, baseline):
    return f"/api/v1/projects/{project.id}/scan-jobs/{job.id}/comparison?baseline_job_id={baseline.id}"


@pytest.fixture
def network_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))


@pytest.fixture
def approval(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin)
    return scope_service.approve_scope(db, authorization.id, admin)


def make_job(db, asset, profile, *, status=ScanStatus.COMPLETED, by=None, queued=None, finished=None, approval=None,
             authorization=None, error=None, scanner=None, module=None, config=None):
    queued = queued or NOW - timedelta(hours=2)
    job = ScanJob(project_id=asset.project_id, asset_id=asset.id, profile_id=profile.id if profile else None,
                  module=module or (profile.module if profile else ScanModule.NETWORK),
                  scanner=scanner or (profile.scanner_adapter if profile else "nmap-discovery"),
                  config=config if config is not None else (scan_profile_service.effective_config(profile, None) if profile else {}),
                  status=status, requested_by_id=by.id if by else None, queued_at=queued,
                  started_at=queued + timedelta(minutes=1) if status is not ScanStatus.QUEUED else None,
                  finished_at=finished or (queued + timedelta(minutes=5) if status in (ScanStatus.COMPLETED, ScanStatus.FAILED) else None),
                  authorization_id=authorization.id if authorization else None, scope_approval_id=approval.id if approval else None,
                  error_message=error)
    db.add(job)
    db.commit()
    return job


# ==========================================================================
# History
# ==========================================================================
@pytest.fixture
def history(db, project_a, project_b, asset_a, asset_a2, asset_b, network_profile, admin, analyst):
    jobs = {
        "done": make_job(db, asset_a, network_profile, by=analyst, queued=NOW - timedelta(days=3)),
        "failed": make_job(db, asset_a, network_profile, status=ScanStatus.FAILED, by=admin, queued=NOW - timedelta(days=2),
                           error=f"execution_failed: upstream said Authorization: {SECRET}"),
        "queued": make_job(db, asset_a2, network_profile, status=ScanStatus.QUEUED, by=analyst, queued=NOW - timedelta(days=1)),
        "nuclei": make_job(db, asset_a2, None, scanner="nuclei-api", module=ScanModule.API, by=admin, queued=NOW - timedelta(hours=1)),
        "other": make_job(db, asset_b, network_profile, by=admin, queued=NOW),
    }
    finding_service.ingest_result(db, jobs["done"], result(jobs["done"], [finding(asset_a, rule="1", scanner="nmap-discovery"),
                                                                        finding(asset_a, rule="2", title="Other", scanner="nmap-discovery")]))
    db.commit()
    return jobs


def test_history_requires_sign_in_and_viewer_members_read_it(client, history, project_a, viewer_headers):
    assert client.get(jobs_url(project_a)).status_code == 401
    # Task 4 (2026-11-25): a viewer MEMBER reads the project's scan history
    assert client.get(jobs_url(project_a), headers=viewer_headers).status_code == 200


def test_history_is_project_scoped_ordered_and_counted(client, history, project_a, project_b, analyst_headers):
    r = client.get(jobs_url(project_a), headers=analyst_headers)
    assert r.status_code == 200 and r.headers["x-total-count"] == "4"
    ids = [j["id"] for j in r.json()]
    assert ids == [str(history[k].id) for k in ("nuclei", "queued", "failed", "done")]  # newest queued first
    assert str(history["other"].id) not in ids
    asc = [j["id"] for j in client.get(jobs_url(project_a), params={"order": "asc"}, headers=analyst_headers).json()]
    assert asc == list(reversed(ids))
    assert client.get(f"/api/v1/projects/{uuid.uuid4()}/scan-jobs", headers=analyst_headers).status_code == 404


def test_history_enrichment_is_recorded_facts_only(client, history, project_a, analyst_headers):
    rows = {j["id"]: j for j in client.get(jobs_url(project_a), headers=analyst_headers).json()}
    done, failed = rows[str(history["done"].id)], rows[str(history["failed"].id)]
    assert done["finding_count"] == 2 and done["requested_by_name"] == "Ana Lyst" and done["profile_key"] == "network-discovery"
    assert failed["finding_count"] is None  # not completed: no count is claimed
    assert rows[str(history["queued"].id)]["finding_count"] is None
    assert "HISTSECRET" not in failed["error_message"] and "[REDACTED]" in failed["error_message"]
    detail = client.get(f"/api/v1/scan-jobs/{history['done'].id}", headers=analyst_headers).json()
    assert detail["finding_count"] == 2 and detail["profile_name"]


def test_history_filters(client, history, project_a, asset_a2, analyst, analyst_headers):
    def ids(**params):
        r = client.get(jobs_url(project_a), params=params, headers=analyst_headers)
        assert r.status_code == 200, r.text
        return {j["id"] for j in r.json()}, int(r.headers["x-total-count"])
    assert ids(status="completed")[0] == {str(history["done"].id), str(history["nuclei"].id)}
    assert ids(status=["failed", "queued"])[1] == 2
    assert ids(asset_id=str(asset_a2.id))[0] == {str(history["queued"].id), str(history["nuclei"].id)}
    assert ids(module="api")[0] == {str(history["nuclei"].id)}
    assert ids(scanner="nmap-discovery")[1] == 3
    assert ids(requested_by_id=str(analyst.id))[0] == {str(history["done"].id), str(history["queued"].id)}
    day = (NOW - timedelta(days=2)).date().isoformat()
    assert ids(queued_from=day, queued_to=day)[0] == {str(history["failed"].id)}


@pytest.mark.parametrize("params", [{"status": "exploded"}, {"module": "quantum"}, {"limit": 0}, {"limit": 201}, {"offset": -1},
                                    {"queued_from": "2026-11-10", "queued_to": "2026-11-01"}, {"scanner": "Bad Scanner!"}, {"order": "sideways"}])
def test_history_rejects_invalid_filters(client, history, project_a, analyst_headers, params):
    assert client.get(jobs_url(project_a), params=params, headers=analyst_headers).status_code == 422


def test_history_pagination(client, history, project_a, analyst_headers):
    page1 = client.get(jobs_url(project_a), params={"limit": 3, "offset": 0}, headers=analyst_headers)
    page2 = client.get(jobs_url(project_a), params={"limit": 3, "offset": 3}, headers=analyst_headers)
    assert page1.headers["x-total-count"] == page2.headers["x-total-count"] == "4"
    first, second = [j["id"] for j in page1.json()], [j["id"] for j in page2.json()]
    assert len(first) == 3 and len(second) == 1 and not set(first) & set(second)


# ==========================================================================
# Rerun
# ==========================================================================
@pytest.fixture
def finished_job(db, approval, authorization, asset_a, network_profile, analyst):
    return make_job(db, asset_a, network_profile, by=analyst, approval=approval, authorization=authorization)


def rerun(client, job, headers):
    return client.post(f"/api/v1/scan-jobs/{job.id}/rerun", headers=headers)


def _job_count(db):
    return db.scalar(select(func.count()).select_from(ScanJob))


def test_rerun_creates_a_new_job_and_leaves_the_original_untouched(client, db, finished_job, authorization, approval, admin, admin_headers):
    before = {c: getattr(finished_job, c) for c in ("status", "queued_at", "started_at", "finished_at", "config", "authorization_id",
                                                    "scope_approval_id", "requested_by_id", "error_message", "updated_at")}
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 201, r.text
    new = r.json()
    assert new["id"] != str(finished_job.id) and new["status"] == "queued"
    assert new["asset_id"] == str(finished_job.asset_id) and new["profile_id"] == str(finished_job.profile_id)
    assert new["config"] == finished_job.config and new["requested_by_id"] == str(admin.id)
    assert new["authorization_id"] == str(authorization.id) and new["scope_approval_id"] == str(approval.id)
    db.refresh(finished_job)
    assert {c: getattr(finished_job, c) for c in before} == before
    event = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "scan_job.rerun"))
    assert event.metadata_["original_job_id"] == str(finished_job.id) and event.metadata_["new_job_id"] == new["id"]


def test_rerun_permissions_and_unknown_job(client, finished_job, viewer_headers, analyst_headers):
    assert client.post(f"/api/v1/scan-jobs/{finished_job.id}/rerun").status_code == 401
    assert rerun(client, finished_job, viewer_headers).status_code == 403
    assert client.post(f"/api/v1/scan-jobs/{uuid.uuid4()}/rerun", headers=analyst_headers).status_code == 404
    assert rerun(client, finished_job, analyst_headers).status_code == 201


@pytest.mark.parametrize("state", [ScanStatus.QUEUED, ScanStatus.RUNNING])
def test_rerun_refuses_unfinished_jobs(client, db, finished_job, admin_headers, state):
    finished_job.status = state
    db.commit()
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 409 and state.value in r.json()["detail"]


@pytest.mark.parametrize("state", [ScanStatus.FAILED, ScanStatus.CANCELLED])
def test_rerun_allows_failed_and_cancelled(client, db, finished_job, admin_headers, state):
    finished_job.status = state
    db.commit()
    assert rerun(client, finished_job, admin_headers).status_code == 201


def test_rerun_revalidates_expired_authorization(client, db, finished_job, authorization, admin_headers):
    authorization.valid_until = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    count = _job_count(db)
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 409 and "expired" in r.json()["detail"]
    assert _job_count(db) == count  # the old job's authorization was not reused


def test_rerun_revalidates_revoked_and_changed_scope(client, db, finished_job, authorization, asset_a2, admin_headers):
    r = client.post(f"/api/v1/authorizations/{authorization.id}/scope", json={"asset_id": str(asset_a2.id), "decision": "included"},
                    headers=admin_headers)
    assert r.status_code == 201
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 409 and "approval_invalidated" in r.json()["detail"]
    client.post(f"/api/v1/authorizations/{authorization.id}/revoke", json={"reason": "ended"}, headers=admin_headers)
    assert rerun(client, finished_job, admin_headers).status_code == 409


def test_rerun_refuses_disabled_profile(client, db, finished_job, network_profile, admin_headers):
    network_profile.is_enabled = False
    db.commit()
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 409 and "disabled" in r.json()["detail"]


def test_rerun_checks_asset_profile_compatibility(client, db, finished_job, asset_a, admin_headers):
    asset_a.asset_type = AssetType.WEB_APPLICATION  # network-discovery does not scan web applications
    db.commit()
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 422 and "does not support asset type" in r.json()["detail"]


def test_rerun_refuses_a_changed_target(client, db, finished_job, asset_a, admin_headers):
    asset_a.target = "elsewhere.example.com"
    db.commit()
    count = _job_count(db)
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 409 and "target changed" in r.json()["detail"]
    assert _job_count(db) == count


def test_rerun_refuses_changed_configuration_or_adapter(client, db, finished_job, network_profile, admin_headers):
    finished_job.config = {k: v for k, v in finished_job.config.items() if k != "timing"}
    db.commit()
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 409 and "configuration changed" in r.json()["detail"] and "timing" in r.json()["detail"]
    finished_job.config = scan_profile_service.effective_config(network_profile, None)
    finished_job.scanner = "nuclei-api"
    db.commit()
    r = rerun(client, finished_job, admin_headers)
    assert r.status_code == 409 and "instead of 'nuclei-api'" in r.json()["detail"]


def test_rerun_refuses_unimplemented_scanners(client, db, project_a, authorization, admin, admin_headers, planned_profile):
    planned = planned_profile   # a temporary planned adapter (all roadmap adapters are implemented since Phase 1)
    host_asset = Asset(project_id=project_a.id, name="Host", asset_type=AssetType.HOST, target="lab-host-1")
    db.add(host_asset); db.commit()
    job = make_job(db, host_asset, planned, status=ScanStatus.FAILED, by=admin)
    r = rerun(client, job, admin_headers)
    assert r.status_code == 409 and "not available for execution" in r.json()["detail"]


SPEC_V1 = json.dumps({"openapi": "3.0.3", "info": {"title": "Billing", "version": "1"}, "servers": [{"url": "https://api.example.com"}],
                      "paths": {"/invoices": {"get": {"responses": {"200": {"description": "ok"}}}}}})
SPEC_V2 = SPEC_V1.replace('"version": "1"', '"version": "2"')


def test_rerun_preserves_the_exact_openapi_specification(client, db, project_a, authorization, admin, admin_headers):
    api_asset = Asset(project_id=project_a.id, name="Billing API", asset_type=AssetType.API, target="https://api.example.com")
    db.add(api_asset); db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=api_asset.id, decision=ScopeDecision.INCLUDED), admin)
    approval = scope_service.approve_scope(db, authorization.id, admin)
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "api-openapi-checks"))
    v1 = openapi_service.import_specification(db, api_asset.id, SpecificationImportRequest(content=SPEC_V1, acknowledged=True), admin)
    job = make_job(db, api_asset, profile, by=admin, approval=approval, authorization=authorization)
    # Without a recorded document the input cannot be reproduced.
    r = rerun(client, job, admin_headers)
    assert r.status_code == 409 and "did not record which API specification" in r.json()["detail"]
    audit_service.record(db, "execution.completed", outcome="success", detail="done", scan_job_id=job.id, project_id=project_a.id,
                         asset_id=api_asset.id, metadata={"specification_version": v1.version, "specification_sha256": v1.content_sha256})
    db.commit()
    assert rerun(client, job, admin_headers).status_code == 201  # same document: allowed
    openapi_service.import_specification(db, api_asset.id, SpecificationImportRequest(content=SPEC_V2, acknowledged=True), admin)
    r = rerun(client, job, admin_headers)
    assert r.status_code == 409 and "specification changed since the original job (v1 -> v2)" in r.json()["detail"]


# ==========================================================================
# Comparison
# ==========================================================================
def _ingest(db, job, findings, finished):
    # The result's finish time is the scan time ingestion records (incl. a
    # system reopen); keep it equal to the job's, as the worker does.
    finding_service.ingest_result(db, job, result(job, findings, finished=finished))
    job.status, job.finished_at = ScanStatus.COMPLETED, finished
    db.commit()


@pytest.fixture
def pair(db, asset_a, network_profile, analyst):
    """Baseline: A, B(high), C(low), D, R, X. Analyst resolves D and R. Target: A, B(low), C(high), N, R (reported again)."""
    t0 = datetime.now(UTC) - timedelta(hours=3)
    base = make_job(db, asset_a, network_profile, status=ScanStatus.RUNNING, by=analyst, queued=t0)
    f = lambda rule, sev, **kw: finding(asset_a, rule=rule, title=f"Issue {rule}", location=f"tcp/{rule}", severity=sev, scanner="nmap-discovery", **kw)
    _ingest(db, base, [f("A", Severity.MEDIUM), f("B", Severity.HIGH), f("C", Severity.LOW), f("D", Severity.MEDIUM),
                       f("R", Severity.MEDIUM), f("X", Severity.LOW)], finished=datetime.now(UTC) - timedelta(seconds=30))
    by_title = {x.title: x for x in db.scalars(select(Finding).where(Finding.asset_id == asset_a.id))}
    for name in ("Issue D", "Issue R"):
        finding_lifecycle.change_status(db, by_title[name], FindingStatus.RESOLVED, actor=analyst, reason="patched upstream")
    db.commit()
    target = make_job(db, asset_a, network_profile, status=ScanStatus.RUNNING, by=analyst, queued=datetime.now(UTC) - timedelta(seconds=20))
    _ingest(db, target, [f("A", Severity.MEDIUM), f("B", Severity.LOW), f("C", Severity.HIGH), f("N", Severity.CRITICAL),
                         f("R", Severity.MEDIUM), f("A", Severity.MEDIUM)],  # A twice: one occurrence
            finished=datetime.now(UTC) + timedelta(seconds=1))
    return base, target, by_title


def _state(db):
    return (sorted((str(f.id), f.status.value, f.reopened_count) for f in db.scalars(select(Finding))),
            db.scalar(select(func.count()).select_from(FindingStatusChange)), db.scalar(select(func.count()).select_from(AuditEvent)))


def test_comparison_categories(client, db, pair, project_a, analyst_headers):
    base, target, by_title = pair
    before = _state(db)
    r = client.get(compare_url(project_a, target, base), headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["counts"] == {"new": 1, "reopened": 1, "persisting": 3, "severity_increased": 1, "severity_decreased": 1,
                              "unchanged": 1, "no_longer_observed": 2}
    cat = {i["title"]: i for i in body["items"]}
    assert cat["Issue N"]["category"] == "new" and cat["Issue N"]["baseline_severity"] is None
    assert cat["Issue R"]["category"] == "reopened"
    assert cat["Issue C"]["category"] == "severity_increased" and (cat["Issue C"]["baseline_severity"], cat["Issue C"]["target_severity"]) == ("low", "high")
    assert cat["Issue B"]["category"] == "severity_decreased"
    assert cat["Issue A"]["category"] == "unchanged"
    # Absent findings are candidates, not verdicts; only an analyst's own verdict is reported.
    assert cat["Issue X"]["category"] == "no_longer_observed" and cat["Issue X"]["analyst_verdict"] is None
    assert cat["Issue X"]["current_status"] == "open"
    assert cat["Issue D"]["analyst_verdict"] == "resolved"
    assert body["items"][0]["category"] == "new"  # most important first
    assert body["target_job"]["finding_count"] == 5 and body["baseline_job"]["finding_count"] == 6
    assert _state(db) == before  # nothing changed: no status, no history, no audit


def test_comparison_category_filter_and_pagination(client, pair, project_a, analyst_headers):
    base, target, _ = pair
    url = compare_url(project_a, target, base)
    persisting = client.get(url + "&category=persisting", headers=analyst_headers).json()
    assert persisting["total"] == 3 and {i["category"] for i in persisting["items"]} == {"severity_increased", "severity_decreased", "unchanged"}
    gone = client.get(url + "&category=no_longer_observed&limit=1&offset=1", headers=analyst_headers).json()
    assert gone["total"] == 2 and len(gone["items"]) == 1
    assert client.get(url + "&category=resolved", headers=analyst_headers).status_code == 422
    assert client.get(url + "&limit=501", headers=analyst_headers).status_code == 422


def test_comparison_redacts_scanner_text(client, db, pair, project_a, analyst_headers):
    base, target, _ = pair
    new = db.scalar(select(Finding).where(Finding.title == "Issue N"))  # created by the target scan
    new.title = f"Leak Authorization: {SECRET}"
    db.commit()
    text = client.get(compare_url(project_a, target, base), headers=analyst_headers).text
    assert "HISTSECRET" not in text and "[REDACTED]" in text


def test_comparison_rejects_unfinished_and_incompatible_jobs(client, db, pair, project_a, asset_a, asset_a2, network_profile, analyst_headers):
    base, target, _ = pair
    failed = make_job(db, asset_a, network_profile, status=ScanStatus.FAILED)
    r = client.get(compare_url(project_a, target, failed), headers=analyst_headers)
    assert r.status_code == 409 and "only completed jobs" in r.json()["detail"]
    other_asset = make_job(db, asset_a2, network_profile, finished=NOW - timedelta(days=1))
    r = client.get(compare_url(project_a, target, other_asset), headers=analyst_headers)
    assert r.status_code == 409 and "different assets" in r.json()["detail"]
    nuclei = make_job(db, asset_a, None, scanner="nuclei-api", module=ScanModule.API, finished=NOW - timedelta(days=1))
    r = client.get(compare_url(project_a, target, nuclei), headers=analyst_headers)
    assert r.status_code == 409 and "different scanners" in r.json()["detail"] and "different assessment modules" in r.json()["detail"]
    assert client.get(compare_url(project_a, target, target), headers=analyst_headers).status_code == 422
    r = client.get(compare_url(project_a, base, target), headers=analyst_headers)  # baseline newer than target
    assert r.status_code == 422 and "earlier scan" in r.json()["detail"]


def test_comparison_hides_other_projects_jobs(client, db, pair, project_a, project_b, asset_b, network_profile, analyst_headers, viewer_headers):
    base, target, _ = pair
    foreign = make_job(db, asset_b, network_profile, finished=NOW - timedelta(days=1))
    for url in (compare_url(project_a, target, foreign), compare_url(project_b, target, base),
                compare_url(project_a, target, type("J", (), {"id": uuid.uuid4()}))):
        r = client.get(url, headers=analyst_headers)
        assert r.status_code == 404 and r.json()["detail"] == "Scan job not found"
    # Task 4 (2026-11-25): a viewer MEMBER reads the comparison of their project
    assert client.get(compare_url(project_a, target, base), headers=viewer_headers).status_code == 200
    assert client.get(compare_url(project_a, target, base)).status_code == 401


def test_comparison_warns_about_changed_context(client, db, pair, project_a, analyst_headers):
    base, target, _ = pair
    target.config = {**target.config, "timing": "normal"}
    for job, version in ((base, "7.94"), (target, "7.95")):
        audit_service.record(db, "execution.completed", outcome="success", detail="done", scan_job_id=job.id,
                             project_id=project_a.id, asset_id=job.asset_id, metadata={"scanner_version": version})
    db.commit()
    body = client.get(compare_url(project_a, target, base), headers=analyst_headers).json()
    assert any("configuration differed (timing)" in w for w in body["warnings"])
    assert any("scanner version changed" in w for w in body["warnings"])
    assert body["baseline_job"]["scanner_version"] == "7.94"


def test_comparison_of_identical_runs_has_no_changes(client, db, asset_a, network_profile, project_a, analyst_headers):
    t = datetime.now(UTC)
    a = make_job(db, asset_a, network_profile, status=ScanStatus.RUNNING, queued=t - timedelta(hours=1))
    _ingest(db, a, [finding(asset_a, rule="Z", scanner="nmap-discovery")], finished=t - timedelta(minutes=30))
    b = make_job(db, asset_a, network_profile, status=ScanStatus.RUNNING, queued=t - timedelta(minutes=20))
    _ingest(db, b, [finding(asset_a, rule="Z", scanner="nmap-discovery")], finished=t)
    body = client.get(compare_url(project_a, b, a), headers=analyst_headers).json()
    assert body["counts"]["unchanged"] == 1 and sum(v for k, v in body["counts"].items() if k not in ("unchanged", "persisting")) == 0
    assert body["warnings"] == []


# ==========================================================================
# Day 26 security fix: an approval covers the approved target only
# ==========================================================================
def test_target_edited_after_approval_is_not_authorized(client, db, project_a, authorization, approval, asset_a, network_profile,
                                                         admin, admin_headers):
    body = {"asset_id": str(asset_a.id), "profile_id": str(network_profile.id)}
    assert client.patch(f"/api/v1/assets/{asset_a.id}", json={"target": "unapproved.example.org"}, headers=admin_headers).status_code == 200
    r = client.post(jobs_url(project_a), json=body, headers=admin_headers)
    # K10 (2026-11-23): the edit now also invalidates the approval outright (stricter).
    assert r.status_code == 409
    assert any(k in r.json()["detail"] for k in ("target_changed_since_approval", "approval_invalidated"))
    decision = scope_service.evaluate_asset(db, asset_a)
    assert decision.approved is False and decision.reason in ("target_changed_since_approval", "approval_invalidated")
    # Re-approving the scope covers the new target again.
    scope_service.approve_scope(db, authorization.id, admin)
    assert client.post(jobs_url(project_a), json=body, headers=admin_headers).status_code == 201


def test_worker_revalidation_refuses_an_edited_target(db, project_a, approval, authorization, asset_a, network_profile, admin):
    from app.services import scan_job_service
    from app.schemas.scan_job import ScanJobCreate
    from app.services.exceptions import ScanNotAuthorized
    job = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=asset_a.id, profile_id=network_profile.id), admin)
    asset_a.target = "swapped.example.org"
    db.commit()
    with pytest.raises(ScanNotAuthorized) as exc:
        scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.NETWORK)
    assert exc.value.reason == "target_changed_since_approval" and job.status is ScanStatus.QUEUED


def test_reapproval_only_when_a_target_changed(db, authorization, approval, asset_a, admin):
    from app.services.exceptions import ConflictError
    with pytest.raises(ConflictError, match="already approved"):
        scope_service.approve_scope(db, authorization.id, admin)  # nothing changed: still refused
    asset_a.target = "moved.example.com"
    db.commit()
    new = scope_service.approve_scope(db, authorization.id, admin)
    db.refresh(approval)
    assert new.version == approval.version + 1 and approval.invalidated_at is not None
    assert approval.invalidation_reason == "asset target changed since approval"
    assert any(e["target"] == "moved.example.com" for e in new.entries_snapshot)
    assert scope_service.evaluate_asset(db, asset_a).approved
