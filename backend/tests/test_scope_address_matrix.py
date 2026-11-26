"""Address-exclusion acceptance matrix (2026-11-19 recovery, cases 1-12).

One test per case of the review table; each states the level it exercises.
Synthetic fixtures on the guarded test database only; no scanner runs (Nmap
uses a recording fake runner); DNS is the in-process test resolver.
"""
import pytest
from sqlalchemy import select

import app.scanners.network.nmap as nmap_module
from app.models.enums import AssetType, ScanModule, ScanStatus
from app.schemas.authorization import AuthorizationCreate
from app.services import authorization_service, scope_service
from app.services.exceptions import ScanNotAuthorized
from tests.conftest import authorization_body
from tests.test_nmap_adapter import FakeRunner
from tests.test_scope_address_exclusions import (
    approve, decide, exclude, include, make_asset, network_profile, nmap_worker, queue, revalidation_reason,
)

API = "/api/v1"
RANGE = "10.250.250.0/24"


def excluded_range(db, project, authorization, admin, cidr=RANGE):
    exclude(db, authorization, admin, make_asset(db, project, AssetType.NETWORK_RANGE, cidr))


def api_refuses(client, project, asset, headers, profile_key="network-discovery"):
    from app.models.scan_profile import ScanProfile
    return client.post(f"{API}/projects/{project.id}/scan-jobs",
                       json={"asset_id": str(asset.id), "profile_id": str(_profile(project, profile_key).id)}, headers=headers)


_db_holder = {}


def _profile(project, key):
    from app.models.scan_profile import ScanProfile
    return _db_holder["db"].scalar(select(ScanProfile).where(ScanProfile.key == key))


@pytest.fixture(autouse=True)
def _db_for_helpers(db):
    _db_holder["db"] = db
    yield
    _db_holder.clear()


# Cases 1-3: excluded /24 overlaps an IP, a web URL and an API URL (API level)
@pytest.mark.parametrize("case, asset_type, target, module, profile_key", [
    (1, AssetType.IP_ADDRESS, "10.250.250.20", ScanModule.NETWORK, "network-discovery"),
    (2, AssetType.WEB_APPLICATION, "http://10.250.250.10/", ScanModule.WEB, "web-passive"),
    (3, AssetType.API, "http://10.250.250.10/api/", ScanModule.API, "api-openapi-checks"),
])
def test_cases_1_to_3_api_level_reject(client, db, project_a, authorization, admin, admin_headers, case, asset_type, target, module, profile_key):
    asset = make_asset(db, project_a, asset_type, target)
    include(db, authorization, admin, asset)
    excluded_range(db, project_a, authorization, admin)
    approve(db, authorization, admin)
    assert decide(db, asset, module).reason == "target_overlaps_exclusion", case
    r = api_refuses(client, project_a, asset, admin_headers, profile_key)
    assert r.status_code == 409 and "target_overlaps_exclusion" in r.json()["detail"], case


def test_case_4_non_overlapping_range_does_not_reject(db, project_a, authorization, admin):
    asset = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.20")
    include(db, authorization, admin, asset)
    excluded_range(db, project_a, authorization, admin, "10.250.250.128/25")
    approve(db, authorization, admin)
    d = decide(db, asset)
    assert d.approved and d.reason == "approved"          # other checks (approval, type) still applied and passed


def test_case_5_hostname_resolving_into_exclusion_rejected_by_worker(db, project_a, authorization, admin, asset_a):
    include(db, authorization, admin, asset_a)              # a.example.com -> 93.184.215.9 (test DNS)
    approve(db, authorization, admin)
    job = queue(db, project_a, asset_a, admin)
    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="M-5", status="draft")), admin)
    excluded_range(db, project_a, addendum, admin, "93.184.215.0/24")
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    db.refresh(job)
    assert job.outcome == "scope_rejected" and revalidation_reason(db, job) == "target_overlaps_exclusion"
    assert runner.calls == []


def test_case_6_and_11_dns_change_after_api_validation_worker_rejects(db, project_a, authorization, admin, asset_a, monkeypatch):
    include(db, authorization, admin, asset_a)
    approve(db, authorization, admin)
    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="M-6", status="draft")), admin)
    excluded_range(db, project_a, addendum, admin, "198.51.100.0/24")
    job = queue(db, project_a, asset_a, admin)              # API validation passed: the job is QUEUED
    assert job.status is ScanStatus.QUEUED
    monkeypatch.setattr(nmap_module, "system_resolver", lambda h: ["198.51.100.20"])   # answer moves into the exclusion
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    db.refresh(job)
    assert job.outcome == "scope_rejected" and revalidation_reason(db, job) == "target_overlaps_exclusion"
    assert runner.calls == []                               # rejected before any scanner process


def test_case_7_nmap_uses_worker_pinned_address(db, project_a, authorization, admin, asset_a, monkeypatch):
    include(db, authorization, admin, asset_a)
    approve(db, authorization, admin)
    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="M-7", status="draft")), admin)
    excluded_range(db, project_a, addendum, admin, "198.51.100.0/24")
    job = queue(db, project_a, asset_a, admin)
    lookups = []
    monkeypatch.setattr(nmap_module, "system_resolver", lambda h: lookups.append(h) or ["93.184.215.9"])
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    argv = runner.calls[0][1]
    assert argv[-1] == "93.184.215.9" and "a.example.com" not in argv and lookups == ["a.example.com"]


@pytest.mark.parametrize("target, excluded, expect", [
    ("2001:db8:1::5", "2001:db8:1::/48", "target_overlaps_exclusion"),      # IPv6 in IPv6
    ("::ffff:10.250.250.20", RANGE, "target_overlaps_exclusion"),           # IPv4-mapped IPv6 vs IPv4 range
    ("2001:db8:2::5", RANGE, "approved"),                                    # different families never overlap
])
def test_case_8_ipv4_ipv6_overlap(db, project_a, authorization, admin, target, excluded, expect):
    asset = make_asset(db, project_a, AssetType.HOST, target)
    include(db, authorization, admin, asset)
    excluded_range(db, project_a, authorization, admin, excluded)
    approve(db, authorization, admin)
    assert decide(db, asset).reason == expect


def test_case_9_dns_unavailable_fails_closed(db, project_a, authorization, admin, asset_a, monkeypatch):
    include(db, authorization, admin, asset_a)
    approve(db, authorization, admin)
    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="M-9", status="draft")), admin)
    excluded_range(db, project_a, addendum, admin, "198.51.100.0/24")

    def down(host):
        raise OSError("resolver unavailable")

    monkeypatch.setattr(nmap_module, "system_resolver", down)
    with pytest.raises(ScanNotAuthorized) as exc:
        scope_service.validate_resolved_target(db, asset_a)
    assert exc.value.reason == "exclusion_check_unresolved"


def test_case_10_broad_target_overlapping_exclusion_rejected_not_narrowed(db, project_a, authorization, admin):
    broad = make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.250.0.0/16")
    include(db, authorization, admin, broad)
    exclude(db, authorization, admin, make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.20"))
    approve(db, authorization, admin)
    assert decide(db, broad).reason == "target_overlaps_exclusion"


def test_case_12_existing_checks_still_enforced(client, db, project_a, authorization, admin, admin_headers):
    """Membership, approval, revocation and asset-type checks are unchanged."""
    from app.services import auth_service
    from tests.conftest import STRONG_PASSWORD
    asset = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.251.9")
    include(db, authorization, admin, asset)
    assert decide(db, asset).reason == "not_approved"                       # never approved
    approve(db, authorization, admin)
    assert decide(db, asset).approved
    assert decide(db, asset, ScanModule.WEB).reason == "asset_type_unsupported"
    outsider = auth_service.register_user(db, organization_id=auth_service.default_organization_id(db), email="outsider@matrix.example", full_name="Outsider", password=STRONG_PASSWORD)
    token = client.post(f"{API}/auth/login", json={"email": outsider.email, "password": STRONG_PASSWORD}).json()["access_token"]
    r = api_refuses(client, project_a, asset, {"Authorization": f"Bearer {token}"})
    assert r.status_code == 404                                              # non-member: invisible project
    from app.schemas.authorization import AuthorizationRevoke
    authorization_service.revoke_authorization(db, authorization.id, AuthorizationRevoke(reason="ended"), admin)
    assert decide(db, asset).reason == "revoked"
