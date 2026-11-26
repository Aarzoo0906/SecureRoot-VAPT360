"""Day 8: scan profiles, scan-job creation, authorization integration, lifecycle."""
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.enums import AssetType, ScanModule, ScanStatus, ScopeDecision
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.schemas.scan_job import ScanJobCreate
from app.schemas.scan_profile import validate_profile_config
from app.schemas.scope import ScopeEntryCreate
from app.services import scan_job_service, scan_profile_service, scope_service
from app.services.exceptions import ConflictError, ScanNotAuthorized, ValidationFailed
from app.services.queue import DatabaseQueue, QueueSubmissionError

PROFILES = "/api/v1/scan-profiles"
JOBS = "/api/v1/scan-jobs"


def project_jobs(project_id) -> str:
    return f"/api/v1/projects/{project_id}/scan-jobs"


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------
@pytest.fixture
def web_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "web-passive"))


@pytest.fixture
def network_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))


@pytest.fixture
def mobile_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "mobile-static"))


@pytest.fixture
def approval(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(
        db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin
    )
    return scope_service.approve_scope(db, authorization.id, admin)


@pytest.fixture
def approved_asset(approval, asset_a) -> Asset:
    return asset_a


def body(asset, profile, **extra) -> dict:
    return {"asset_id": str(asset.id), "profile_id": str(profile.id), **extra}


# --------------------------------------------------------------------------
# Scan profiles
# --------------------------------------------------------------------------
def test_list_profiles(client, analyst_headers):
    r = client.get(PROFILES, headers=analyst_headers)
    assert r.status_code == 200, r.text
    profiles = r.json()
    # Exactly the four product categories (cloud retired 2026-11-23).
    assert {p["module"] for p in profiles} == {"web", "api", "mobile", "network"}
    assert {p["key"]: p["adapter_implemented"] for p in profiles} == {
        "web-passive": True, "api-passive": True, "api-openapi-checks": True, "mobile-static": True,
        "network-discovery": True,
    }
    assert all(p["is_enabled"] for p in profiles)
    assert client.get(PROFILES).status_code == 401


def test_list_profiles_filtered_by_module(client, admin_headers):
    r = client.get(f"{PROFILES}?module=network", headers=admin_headers)
    assert [p["key"] for p in r.json()] == ["network-discovery"]
    assert r.json()[0]["supported_asset_types"] == ["domain", "host", "ip_address", "network_range"]


def test_get_profile(client, web_profile, analyst_headers):
    r = client.get(f"{PROFILES}/{web_profile.id}", headers=analyst_headers)
    assert r.status_code == 200
    assert r.json()["scanner_adapter"] == "zap-baseline"
    assert r.json()["config"]["mode"] == "passive"
    assert client.get(f"{PROFILES}/{uuid.uuid4()}", headers=analyst_headers).status_code == 404


def test_disabled_profile_hidden_and_rejected(client, db, web_profile, approved_asset, project_a, admin_headers):
    web_profile.is_enabled = False
    db.commit()
    assert web_profile.id not in {uuid.UUID(p["id"]) for p in client.get(PROFILES, headers=admin_headers).json()}
    assert web_profile.id in {uuid.UUID(p["id"]) for p in client.get(f"{PROFILES}?include_disabled=true", headers=admin_headers).json()}
    r = client.post(project_jobs(project_a.id), json=body(approved_asset, web_profile), headers=admin_headers)
    assert r.status_code == 409 and "disabled" in r.json()["detail"]


@pytest.mark.parametrize(
    "module,config,message",
    [
        (ScanModule.WEB, {"mode": "aggressive"}, "mode"),
        (ScanModule.WEB, {"max_depth": 99}, "max_depth"),
        (ScanModule.WEB, {"max_duration_minutes": 1}, "max_duration_minutes"),
        (ScanModule.WEB, {"command": "nmap -sS"}, "command"),
        (ScanModule.WEB, {"binary_path": "/usr/bin/zap"}, "binary_path"),
        (ScanModule.NETWORK, {"port_set": "1-65535"}, "port_set"),
        (ScanModule.NETWORK, {"timing": "insane"}, "timing"),
        (ScanModule.NETWORK, {"ports": ["22; rm -rf /"]}, "scalar"),
        (ScanModule.PUBLIC_CLOUD, {}, "no longer supported"),     # retired module
        (ScanModule.PRIVATE_CLOUD, {}, "no longer supported"),
        (ScanModule.MOBILE, {"analysis": "dynamic"}, "analysis"),
        (ScanModule.API, {"extra": {"nested": True}}, "nested"),
        (ScanModule.API, "not-an-object", "object"),
    ],
)
def test_invalid_configuration_rejected(module, config, message):
    with pytest.raises(ValueError) as exc:
        validate_profile_config(module, config)
    assert message in str(exc.value)


@pytest.mark.parametrize("key", ["aws_secret_access_key", "password", "api_token", "PRIVATE_KEY", "credentials"])
def test_secret_like_configuration_rejected(key):
    with pytest.raises(ValueError) as exc:
        validate_profile_config(ScanModule.NETWORK, {key: "AKIA..."})
    assert "credentials" in str(exc.value)


def test_create_profile_rejects_unknown_adapter(db):
    with pytest.raises(ValidationFailed):
        scan_profile_service.create_profile(
            db, key="x", name="x", module=ScanModule.WEB, scanner_adapter="/bin/sh"
        )
    with pytest.raises(ValidationFailed):  # adapter from another module
        scan_profile_service.create_profile(
            db, key="x", name="x", module=ScanModule.WEB, scanner_adapter="nmap-discovery"
        )


def test_profiles_are_read_only_over_http(client, web_profile, admin_headers):
    assert client.post(PROFILES, json={"key": "x"}, headers=admin_headers).status_code == 405
    assert client.patch(f"{PROFILES}/{web_profile.id}", json={"is_enabled": False}, headers=admin_headers).status_code == 405
    assert client.delete(f"{PROFILES}/{web_profile.id}", headers=admin_headers).status_code == 405


# --------------------------------------------------------------------------
# Scan-job creation
# --------------------------------------------------------------------------
def test_successful_creation_starts_queued(client, db, project_a, approved_asset, network_profile, approval, authorization, analyst, analyst_headers):
    before = datetime.now(UTC)
    r = client.post(project_jobs(project_a.id), json=body(approved_asset, network_profile), headers=analyst_headers)
    assert r.status_code == 201, r.text
    job = r.json()
    assert job["status"] == "queued"
    assert job["project_id"] == str(project_a.id) and job["asset_id"] == str(approved_asset.id)
    assert job["profile_id"] == str(network_profile.id)
    assert job["module"] == "network" and job["scanner"] == "nmap-discovery"
    assert network_profile.config.items() <= job["config"].items()  # adapter schema may add defaulted keys
    assert job["requested_by_id"] == str(analyst.id)
    assert job["authorization_id"] == str(authorization.id)
    assert job["scope_approval_id"] == str(approval.id)
    assert job["queue_reference"] == f"db:{job['id']}"
    queued_at = datetime.fromisoformat(job["queued_at"])
    assert queued_at.tzinfo is not None and queued_at >= before - timedelta(seconds=5)
    assert job["started_at"] is None and job["finished_at"] is None and job["error_message"] is None
    assert db.scalar(select(func.count()).select_from(Finding)) == 0


def test_overrides_merged_and_validated(client, project_a, approved_asset, network_profile, admin_headers):
    ok = body(approved_asset, network_profile, config_overrides={"port_set": "top-1000"})
    r = client.post(project_jobs(project_a.id), json=ok, headers=admin_headers)
    assert r.status_code == 201 and r.json()["config"]["port_set"] == "top-1000"
    assert r.json()["config"]["timing"] == "polite"
    bad = body(approved_asset, network_profile, config_overrides={"timing": "insane"})
    assert client.post(project_jobs(project_a.id), json=bad, headers=admin_headers).status_code == 422
    secret = body(approved_asset, network_profile, config_overrides={"auth_token": "abc"})
    r = client.post(project_jobs(project_a.id), json=secret, headers=admin_headers)
    assert r.status_code == 422 and "credentials" in r.json()["detail"]


def test_untrusted_fields_rejected(client, project_a, approved_asset, network_profile, admin_headers):
    for extra in (
        {"status": "completed"}, {"queue_reference": "x"}, {"worker_id": "w"},
        {"started_at": datetime.now(UTC).isoformat()}, {"requested_by_id": str(uuid.uuid4())},
        {"authorization_id": str(uuid.uuid4())}, {"scope_approval_id": str(uuid.uuid4())},
        {"project_id": str(uuid.uuid4())}, {"scanner": "nmap"}, {"command": "nmap -A"},
    ):
        r = client.post(project_jobs(project_a.id), json=body(approved_asset, network_profile, **extra), headers=admin_headers)
        assert r.status_code == 422, extra


def test_missing_project_asset_profile(client, project_a, project_b, approved_asset, network_profile, admin_headers):
    assert client.post(project_jobs(uuid.uuid4()), json=body(approved_asset, network_profile), headers=admin_headers).status_code == 404
    missing_asset = {"asset_id": str(uuid.uuid4()), "profile_id": str(network_profile.id)}
    assert client.post(project_jobs(project_a.id), json=missing_asset, headers=admin_headers).status_code == 404
    missing_profile = {"asset_id": str(approved_asset.id), "profile_id": str(uuid.uuid4())}
    assert client.post(project_jobs(project_a.id), json=missing_profile, headers=admin_headers).status_code == 404
    assert client.get(project_jobs(uuid.uuid4()), headers=admin_headers).status_code == 404
    assert client.get(f"{JOBS}/{uuid.uuid4()}", headers=admin_headers).status_code == 404


def test_cross_project_asset_rejected(client, project_b, approved_asset, network_profile, admin_headers):
    r = client.post(project_jobs(project_b.id), json=body(approved_asset, network_profile), headers=admin_headers)
    assert r.status_code == 422 and "different project" in r.json()["detail"]


def test_unsupported_asset_type(client, project_a, approved_asset, mobile_profile, admin_headers):
    r = client.post(project_jobs(project_a.id), json=body(approved_asset, mobile_profile), headers=admin_headers)
    assert r.status_code == 422 and "does not support asset type 'domain'" in r.json()["detail"]


def test_unauthenticated_and_viewer(client, project_a, approved_asset, network_profile, viewer_headers):
    assert client.post(project_jobs(project_a.id), json=body(approved_asset, network_profile)).status_code == 401
    assert client.get(project_jobs(project_a.id)).status_code == 401
    assert client.post(project_jobs(project_a.id), json=body(approved_asset, network_profile), headers=viewer_headers).status_code == 403
    # Task 4 (2026-11-25): a viewer member reads jobs and the profile catalogue
    assert client.get(project_jobs(project_a.id), headers=viewer_headers).status_code == 200
    assert client.get(PROFILES, headers=viewer_headers).status_code == 200


def test_analyst_project_access_rules(client, db, project_a, project_b, approved_asset, network_profile, analyst, analyst_headers, admin_headers):
    job = client.post(project_jobs(project_a.id), json=body(approved_asset, network_profile), headers=admin_headers).json()
    # Listing is per project; another project's listing never shows it.
    assert [j["id"] for j in client.get(project_jobs(project_a.id), headers=analyst_headers).json()] == [job["id"]]
    assert client.get(project_jobs(project_b.id), headers=analyst_headers).json() == []
    assert client.get(f"{JOBS}/{job['id']}", headers=analyst_headers).status_code == 200
    # An analyst may not cancel a job someone else requested.
    assert client.post(f"{JOBS}/{job['id']}/cancel", headers=analyst_headers).status_code == 403
    # Status filter.
    assert client.get(f"{project_jobs(project_a.id)}?status=queued", headers=analyst_headers).json()[0]["id"] == job["id"]
    assert client.get(f"{project_jobs(project_a.id)}?status=completed", headers=analyst_headers).json() == []


# --------------------------------------------------------------------------
# Authorization integration
# --------------------------------------------------------------------------
def _expect_not_authorized(client, project, asset, profile, headers, reason):
    r = client.post(project_jobs(project.id), json=body(asset, profile), headers=headers)
    assert r.status_code == 409, r.text
    assert r.json()["detail"].startswith(f"Scan not authorized ({reason})")


def test_unapproved_asset_rejected(client, db, project_a, authorization, asset_a, network_profile, admin, admin_headers):
    _expect_not_authorized(client, project_a, asset_a, network_profile, admin_headers, "not_in_scope")
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin)
    _expect_not_authorized(client, project_a, asset_a, network_profile, admin_headers, "not_approved")
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_registered_only_asset_rejected(client, project_a, asset_a, network_profile, admin_headers):
    _expect_not_authorized(client, project_a, asset_a, network_profile, admin_headers, "no_authorization")


def test_expired_authorization_rejected(client, db, project_a, authorization, approved_asset, network_profile, admin_headers):
    authorization.valid_until = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    _expect_not_authorized(client, project_a, approved_asset, network_profile, admin_headers, "expired")


def test_revoked_authorization_rejected(client, project_a, authorization, approved_asset, network_profile, admin_headers):
    client.post(f"/api/v1/authorizations/{authorization.id}/revoke", json={"reason": "ended"}, headers=admin_headers)
    _expect_not_authorized(client, project_a, approved_asset, network_profile, admin_headers, "revoked")


def test_excluded_asset_rejected(client, db, project_a, authorization, asset_a, network_profile, admin, admin_headers):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.EXCLUDED, reason="prod"), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    _expect_not_authorized(client, project_a, asset_a, network_profile, admin_headers, "asset_excluded")


def test_scope_changed_after_approval_rejected(client, project_a, authorization, approved_asset, asset_a2, network_profile, admin_headers):
    r = client.post(f"/api/v1/authorizations/{authorization.id}/scope", json={"asset_id": str(asset_a2.id), "decision": "included"}, headers=admin_headers)
    assert r.status_code == 201
    _expect_not_authorized(client, project_a, approved_asset, network_profile, admin_headers, "approval_invalidated")


def test_valid_approved_asset_accepted_for_supported_modules(client, db, project_a, approved_asset, web_profile, network_profile, authorization, admin, admin_headers):
    assert client.post(project_jobs(project_a.id), json=body(approved_asset, network_profile), headers=admin_headers).status_code == 201
    # The web profile only accepts web_application assets (Day 12).
    r = client.post(project_jobs(project_a.id), json=body(approved_asset, web_profile), headers=admin_headers)
    assert r.status_code == 422 and "does not support asset type 'domain'" in r.json()["detail"]
    from app.models.asset import Asset
    from app.models.enums import AssetType
    web_asset = Asset(project_id=project_a.id, name="Shop", asset_type=AssetType.WEB_APPLICATION, target="https://shop.example.com")
    db.add(web_asset); db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=web_asset.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    r = client.post(project_jobs(project_a.id), json=body(web_asset, web_profile), headers=admin_headers)
    assert r.status_code == 201 and r.json()["scanner"] == "zap-baseline" and r.json()["module"] == "web"


def test_manual_flag_does_not_bypass_validation(client, db, project_a, asset_a, network_profile, admin_headers):
    asset_a.is_in_scope = True
    db.commit()
    _expect_not_authorized(client, project_a, asset_a, network_profile, admin_headers, "no_authorization")
    db.refresh(asset_a)
    assert asset_a.is_in_scope is True  # creation refused without touching inventory
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_service_rejects_without_creating(db, project_a, asset_a, network_profile, admin):
    with pytest.raises(ScanNotAuthorized):
        scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=asset_a.id, profile_id=network_profile.id), admin)
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


# --------------------------------------------------------------------------
# Lifecycle
# --------------------------------------------------------------------------
@pytest.fixture
def job(db, project_a, approved_asset, network_profile, admin) -> ScanJob:
    return scan_job_service.create_scan_job(
        db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=network_profile.id), admin
    )


def test_valid_transitions_and_timestamps(db, job):
    assert job.status is ScanStatus.QUEUED and job.started_at is None
    scan_job_service.transition(db, job, ScanStatus.RUNNING, worker_id="worker-1")
    assert job.status is ScanStatus.RUNNING and job.started_at is not None and job.worker_id == "worker-1"
    assert job.finished_at is None
    scan_job_service.transition(db, job, ScanStatus.COMPLETED)
    assert job.status is ScanStatus.COMPLETED and job.finished_at is not None
    assert job.finished_at >= job.started_at >= job.queued_at


@pytest.mark.parametrize(
    "path",
    [
        (ScanStatus.COMPLETED,),                      # queued -> completed
        (ScanStatus.RUNNING, ScanStatus.QUEUED),      # running -> queued
        (ScanStatus.RUNNING, ScanStatus.RUNNING),     # running -> running
        (ScanStatus.CANCELLED, ScanStatus.RUNNING),   # terminal -> anything
        (ScanStatus.FAILED, ScanStatus.COMPLETED),
        (ScanStatus.RUNNING, ScanStatus.COMPLETED, ScanStatus.FAILED),
    ],
)
def test_invalid_transitions_rejected(db, job, path):
    *setup, bad = path
    for step in setup:
        scan_job_service.transition(db, job, step)
    before = job.status
    with pytest.raises(ConflictError):
        scan_job_service.transition(db, job, bad)
    db.refresh(job)
    assert job.status is before


def test_failed_jobs_store_safe_error_only(db, job):
    trace = 'Traceback (most recent call last):\n  File "/app/worker.py", line 10\nKeyError: "AWS_SECRET"'
    scan_job_service.transition(db, job, ScanStatus.FAILED, error_message=trace)
    assert job.error_message == "Scan failed; see server logs"
    assert "AWS_SECRET" not in job.error_message
    assert scan_job_service.sanitize_error("Target unreachable\nsecond line " + "x" * 1000).startswith("Target unreachable")
    assert len(scan_job_service.sanitize_error("x" * 1000)) == 500


def test_status_cannot_be_set_over_http(client, job, admin_headers):
    # No status endpoint exists; the create body rejects it (tested above),
    # and there is no PATCH route for scan jobs at all.
    assert client.patch(f"{JOBS}/{job.id}", json={"status": "completed"}, headers=admin_headers).status_code == 405
    assert client.put(f"{JOBS}/{job.id}", json={"status": "completed"}, headers=admin_headers).status_code == 405


def test_cancellation_rules(client, db, job, admin, analyst, analyst_headers, admin_headers):
    # Admin cancels a queued job and the record says who/when.
    r = client.post(f"{JOBS}/{job.id}/cancel", json={"reason": "wrong window"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "cancelled"
    assert r.json()["cancelled_by_id"] == str(admin.id)
    assert r.json()["cancelled_at"] is not None and r.json()["finished_at"] is not None
    assert r.json()["error_message"] == "Cancelled: wrong window"
    # Terminal: cannot cancel twice.
    assert client.post(f"{JOBS}/{job.id}/cancel", headers=admin_headers).status_code == 409


def test_running_job_cancel_is_recorded_as_a_request(client, db, job, admin_headers):
    """Final sprint Day 1: cancelling a RUNNING job no longer refuses (409);
    it records a request that the owning worker honours. Finished jobs still 409."""
    scan_job_service.transition(db, job, ScanStatus.RUNNING, worker_id="w")
    r = client.post(f"{JOBS}/{job.id}/cancel", headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "running" and r.json()["cancel_requested_at"]
    scan_job_service.transition(db, job, ScanStatus.COMPLETED)
    done = client.post(f"{JOBS}/{job.id}/cancel", headers=admin_headers)
    assert done.status_code == 409 and "queued or running" in done.json()["detail"]


def test_requester_can_cancel_own_job(client, db, project_a, approved_asset, network_profile, analyst, analyst_headers):
    own = scan_job_service.create_scan_job(
        db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=network_profile.id), analyst
    )
    assert client.post(f"{JOBS}/{own.id}/cancel", headers=analyst_headers).status_code == 200


def test_queue_submission_failure_marks_job_failed(client, db, monkeypatch, project_a, approved_asset, network_profile, admin_headers):
    class Broken:
        name = "broken"

        def submit(self, job):
            raise QueueSubmissionError("redis down")

    monkeypatch.setattr(scan_job_service, "get_queue", lambda: Broken())
    r = client.post(project_jobs(project_a.id), json=body(approved_asset, network_profile), headers=admin_headers)
    assert r.status_code == 503, r.text
    jobs = list(db.scalars(select(ScanJob)))
    assert len(jobs) == 1
    assert jobs[0].status is ScanStatus.FAILED
    assert jobs[0].queue_reference is None
    assert jobs[0].error_message == "Queue submission failed"
    assert jobs[0].finished_at is not None


def test_no_duplicate_queue_submissions(db, job):
    reference = job.queue_reference
    assert reference == f"db:{job.id}"
    with pytest.raises(QueueSubmissionError):
        DatabaseQueue().submit(job)
    scan_job_service._submit(db, job)  # no-op when already submitted
    assert job.queue_reference == reference


def test_worker_claim_moves_oldest_queued_to_running(db, project_a, approved_asset, network_profile, admin):
    first = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=network_profile.id), admin)
    second = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=network_profile.id), admin)
    claimed = scan_job_service.claim_next_job(db, "worker-a")
    assert claimed.id == first.id and claimed.status is ScanStatus.RUNNING and claimed.worker_id == "worker-a"
    assert scan_job_service.claim_next_job(db, "worker-b").id == second.id
    assert scan_job_service.claim_next_job(db, "worker-c") is None


def test_jobs_preserve_history_after_profile_disable_and_scope_change(client, db, job, network_profile, authorization, admin_headers):
    network_profile.is_enabled = False
    network_profile.config = {**network_profile.config, "port_set": "top-1000"}
    db.commit()
    client.post(f"/api/v1/authorizations/{authorization.id}/revoke", json={"reason": "ended"}, headers=admin_headers)
    db.refresh(job)
    assert job.config["port_set"] == "top-100"  # frozen snapshot
    assert job.authorization_id == authorization.id
    assert job.status is ScanStatus.QUEUED  # existing jobs are not rewritten by authorization changes
    # Profile cannot be deleted while referenced.
    from sqlalchemy.exc import IntegrityError
    db.delete(network_profile)
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


def test_no_scanner_side_effects(db, job):
    """Creating and transitioning jobs never produces findings."""
    scan_job_service.transition(db, job, ScanStatus.RUNNING)
    scan_job_service.transition(db, job, ScanStatus.COMPLETED)
    assert db.scalar(select(func.count()).select_from(Finding)) == 0
