"""Address-based scope exclusions (Day 2 security improvement).

Rule under test: an active exclusion covering an IP address or CIDR range
blocks every target whose address overlaps it, whichever asset carries that
target. Exclusions win over inclusions; revoked authorizations keep their
existing semantics; asset-id exclusions are unchanged. Host names are checked
against their resolved addresses by the worker right before execution, and
fail closed when they cannot be resolved.

All addresses are lab/documentation ranges; DNS is the test resolver
(tests/conftest.py), nothing leaves the process and no scanner runs.
"""
import uuid

import pytest
from sqlalchemy import select

import app.scanners.network.nmap as nmap_module
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import AssetType, ScanModule, ScanStatus, ScopeDecision
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.scanners.network.nmap import NmapAdapter
from app.scanners.registry import AdapterRegistry
from app.scanners.schemas import ScanTarget
from app.schemas.authorization import AuthorizationCreate, AuthorizationRevoke
from app.schemas.scan_job import ScanJobCreate
from app.schemas.scope import ScopeEntryCreate
from app.services import authorization_service, scan_job_service, scope_addresses, scope_service
from app.services.exceptions import ScanNotAuthorized
from tests.conftest import authorization_body
from tests.test_nmap_adapter import FakeRunner

API = "/api/v1"
NET = ScanModule.NETWORK


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def make_asset(db, project, asset_type, target, name=None) -> Asset:
    asset = Asset(project_id=project.id, name=name or f"{asset_type.value} {target}", asset_type=asset_type, target=target)
    db.add(asset)
    db.commit()
    return asset


def scope(db, authorization, admin, asset, decision, reason=None):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset.id, decision=decision, reason=reason), admin)


def include(db, authorization, admin, *assets):
    for a in assets:
        scope(db, authorization, admin, a, ScopeDecision.INCLUDED)


def exclude(db, authorization, admin, *assets):
    for a in assets:
        scope(db, authorization, admin, a, ScopeDecision.EXCLUDED, "do not test")


def approve(db, authorization, admin):
    return scope_service.approve_scope(db, authorization.id, admin)


def decide(db, asset, module=NET):
    return scope_service.evaluate_asset(db, asset, module=module)


def network_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))


def queue(db, project, asset, admin) -> ScanJob:
    return scan_job_service.create_scan_job(db, project.id, ScanJobCreate(asset_id=asset.id, profile_id=network_profile(db).id), admin)


def nmap_worker(db, runner):
    from tests.test_worker import make_worker
    registry = AdapterRegistry()
    registry.register(NmapAdapter(runner=runner))
    return make_worker(db, "worker-scope-addr", registry=registry)


def revalidation_reason(db, job) -> str | None:
    ev = db.scalar(select(AuditEvent).where(AuditEvent.scan_job_id == job.id, AuditEvent.event_type == "authorization.revalidation"))
    return ev.metadata_.get("reason") if ev else None


# --------------------------------------------------------------------------
# pure address helpers
# --------------------------------------------------------------------------
@pytest.mark.parametrize("asset_type, target, expected", [
    (AssetType.IP_ADDRESS, "10.250.250.20", ["10.250.250.20/32"]),
    (AssetType.NETWORK_RANGE, "10.250.250.0/24", ["10.250.250.0/24"]),
    (AssetType.NETWORK_RANGE, "2001:db8:abcd::/48", ["2001:db8:abcd::/48"]),
    (AssetType.WEB_APPLICATION, "http://10.250.250.10/app", ["10.250.250.10/32"]),
    (AssetType.API, "https://[2001:db8::7]:8443/v1", ["2001:db8::7/128"]),
    (AssetType.WEB_APPLICATION, "https://shop.example.com/", []),
    (AssetType.DOMAIN, "a.example.com", []),
    (AssetType.HOST, "10.250.250.30", ["10.250.250.30/32"]),
    (AssetType.MOBILE_APPLICATION, "com.example.app", []),
])
def test_static_networks(asset_type, target, expected):
    assert [str(n) for n in scope_addresses.static_networks(asset_type, target)] == expected


@pytest.mark.parametrize("asset_type, target, expected", [
    (AssetType.DOMAIN, "A.Example.com.", "a.example.com"),
    (AssetType.WEB_APPLICATION, "https://shop.example.com/x", "shop.example.com"),
    (AssetType.WEB_APPLICATION, "http://10.250.250.10/", None),
    (AssetType.IP_ADDRESS, "10.250.250.20", None),
    (AssetType.HOST, "10.250.250.30", None),
])
def test_hostname_only_for_name_based_targets(asset_type, target, expected):
    assert scope_addresses.hostname(asset_type, target) == expected


# --------------------------------------------------------------------------
# static rule (creation, reruns, status, worker re-check all use evaluate_asset)
# --------------------------------------------------------------------------
def test_excluded_cidr_blocks_included_ipv4_inside_it(client, db, project_a, authorization, admin, admin_headers):
    host = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.20")
    rng = make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.250.250.0/24")
    include(db, authorization, admin, host)
    exclude(db, authorization, admin, rng)
    approve(db, authorization, admin)
    d = decide(db, host)
    assert d.approved is False and d.reason == "target_overlaps_exclusion"
    assert authorization.reference in d.detail and "10.250.250" not in d.detail          # safe detail, no addresses
    with pytest.raises(ScanNotAuthorized) as exc:
        scope_service.validate_asset_for_scan(db, host.id, NET)
    assert exc.value.reason == "target_overlaps_exclusion"
    # Same answer through the API: creation is refused and status explains why.
    r = client.post(f"{API}/projects/{project_a.id}/scan-jobs",
                    json={"asset_id": str(host.id), "profile_id": str(network_profile(db).id)}, headers=admin_headers)
    assert r.status_code == 409 and "target_overlaps_exclusion" in r.json()["detail"]
    status = client.get(f"{API}/assets/{host.id}/authorization-status", headers=admin_headers).json()
    assert status["approved"] is False and status["reason"] == "target_overlaps_exclusion"
    db.refresh(host)
    assert host.is_in_scope is False


def test_included_cidr_containing_excluded_ip_is_refused_whole(db, project_a, authorization, admin):
    rng = make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.250.250.0/28")
    host = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.5")
    include(db, authorization, admin, rng)
    exclude(db, authorization, admin, host)
    approve(db, authorization, admin)
    d = decide(db, rng)
    assert d.approved is False and d.reason == "target_overlaps_exclusion"   # never narrowed, never swept
    assert decide(db, host).reason == "asset_excluded"                     # asset-id rule unchanged


def test_excluded_ipv6_range_blocks_included_ipv6_address(db, project_a, authorization, admin):
    host = make_asset(db, project_a, AssetType.IP_ADDRESS, "2001:db8:abcd::42")
    rng = make_asset(db, project_a, AssetType.NETWORK_RANGE, "2001:db8:abcd::/48")
    include(db, authorization, admin, host)
    exclude(db, authorization, admin, rng)
    approve(db, authorization, admin)
    assert decide(db, host).reason == "target_overlaps_exclusion"


def test_url_with_excluded_ip_literal_is_refused(db, project_a, authorization, admin):
    web = make_asset(db, project_a, AssetType.WEB_APPLICATION, "http://10.250.250.10/")
    api = make_asset(db, project_a, AssetType.API, "http://10.250.250.10/api/")
    ip = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.10")
    include(db, authorization, admin, web, api)
    exclude(db, authorization, admin, ip)
    approve(db, authorization, admin)
    assert decide(db, web, ScanModule.WEB).reason == "target_overlaps_exclusion"
    assert decide(db, api, ScanModule.API).reason == "target_overlaps_exclusion"


def test_excluded_url_ip_literal_blocks_included_ip(db, project_a, authorization, admin):
    web = make_asset(db, project_a, AssetType.WEB_APPLICATION, "http://10.250.250.10/")
    ip = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.10")
    include(db, authorization, admin, ip)
    exclude(db, authorization, admin, web)
    approve(db, authorization, admin)
    assert decide(db, ip).reason == "target_overlaps_exclusion"


def test_non_overlapping_targets_stay_allowed(db, project_a, authorization, admin):
    rng = make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.250.250.0/24")
    v4 = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.251.5")
    v6 = make_asset(db, project_a, AssetType.IP_ADDRESS, "2001:db8::5")          # other family never overlaps
    web = make_asset(db, project_a, AssetType.WEB_APPLICATION, "http://10.250.252.9/")
    include(db, authorization, admin, v4, v6, web)
    exclude(db, authorization, admin, rng)
    approve(db, authorization, admin)
    assert decide(db, v4).approved and decide(db, v6).approved
    assert decide(db, web, ScanModule.WEB).approved


def test_asset_id_exclusion_unchanged_and_takes_its_own_reason(db, project_a, authorization, admin, asset_a):
    exclude(db, authorization, admin, asset_a)                  # a domain: matched by id only
    approve(db, authorization, admin)
    d = decide(db, asset_a)
    assert d.approved is False and d.reason == "asset_excluded"


def test_exclusion_in_another_authorization_wins_and_revocation_lifts_it(db, project_a, authorization, admin):
    host = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.20")
    rng = make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.250.250.0/24")
    include(db, authorization, admin, host)
    approve(db, authorization, admin)
    assert decide(db, host).approved

    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="ADDENDUM-NET", status="draft")), admin)
    exclude(db, addendum, admin, rng)
    d = decide(db, host)
    assert d.reason == "target_overlaps_exclusion" and d.authorization_reference == "ADDENDUM-NET"

    authorization_service.revoke_authorization(db, addendum.id, AuthorizationRevoke(reason="withdrawn"), admin)
    assert decide(db, host).approved                            # revoked exclusion no longer applies (existing semantics)


def test_rerun_is_refused_once_target_overlaps(client, db, project_a, authorization, admin, admin_headers):
    host = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.20")
    include(db, authorization, admin, host)
    approve(db, authorization, admin)
    job = queue(db, project_a, host, admin)
    job.status = ScanStatus.FAILED
    db.commit()
    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="ADDENDUM-RR", status="draft")), admin)
    exclude(db, addendum, admin, make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.250.250.16/28"))
    r = client.post(f"{API}/scan-jobs/{job.id}/rerun", headers=admin_headers)
    assert r.status_code == 409 and "target_overlaps_exclusion" in r.json()["detail"]


# --------------------------------------------------------------------------
# worker time: static re-check and DNS layer
# --------------------------------------------------------------------------
def test_worker_rejects_target_that_newly_overlaps(db, project_a, authorization, admin):
    host = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.250.250.20")
    include(db, authorization, admin, host)
    approve(db, authorization, admin)
    job = queue(db, project_a, host, admin)                      # allowed when queued
    # A new exclusion in another (draft) authorization does not invalidate the
    # job's own approval, so only the address rule can stop it.
    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="ADDENDUM-W", status="draft")), admin)
    exclude(db, addendum, admin, make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.250.250.0/24"))
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and job.outcome == "scope_rejected"
    assert revalidation_reason(db, job) == "target_overlaps_exclusion"
    assert runner.calls == []                                     # nothing executed


@pytest.fixture
def excluded_dns_range(db, project_a, authorization, admin, asset_a):
    """asset_a = a.example.com (test DNS: 93.184.215.9), included and approved;
    a range around that address excluded in a draft addendum."""
    include(db, authorization, admin, asset_a)
    approve(db, authorization, admin)
    job = queue(db, project_a, asset_a, admin)
    addendum = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="ADDENDUM-DNS", status="draft")), admin)
    return job, addendum


def test_domain_resolving_to_excluded_ip_is_rejected_at_the_worker(db, project_a, admin, excluded_dns_range):
    job, addendum = excluded_dns_range
    exclude(db, addendum, admin, make_asset(db, project_a, AssetType.NETWORK_RANGE, "93.184.215.0/24"))
    assert scope_service.evaluate_asset(db, db.get(Asset, job.asset_id), module=NET).approved   # static: no DNS at creation
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and job.outcome == "scope_rejected"
    assert revalidation_reason(db, job) == "target_overlaps_exclusion" and runner.calls == []


def test_dns_change_after_job_creation_is_caught(db, project_a, admin, excluded_dns_range, monkeypatch):
    job, addendum = excluded_dns_range
    exclude(db, addendum, admin, make_asset(db, project_a, AssetType.NETWORK_RANGE, "198.51.100.0/24"))
    # When queued, a.example.com pointed at 93.184.215.9 (outside the exclusion).
    # Before the worker runs, the answer moves into the excluded range.
    monkeypatch.setattr(nmap_module, "system_resolver", lambda host: ["198.51.100.77"])
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    db.refresh(job)
    assert job.outcome == "scope_rejected" and revalidation_reason(db, job) == "target_overlaps_exclusion"
    assert runner.calls == []


def test_unresolvable_name_fails_closed_when_exclusions_exist(db, project_a, admin, excluded_dns_range, monkeypatch):
    job, addendum = excluded_dns_range
    exclude(db, addendum, admin, make_asset(db, project_a, AssetType.NETWORK_RANGE, "198.51.100.0/24"))

    def broken(host):
        raise OSError("no answer")

    monkeypatch.setattr(nmap_module, "system_resolver", broken)
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    db.refresh(job)
    assert job.outcome == "scope_rejected" and revalidation_reason(db, job) == "exclusion_check_unresolved"
    assert runner.calls == []


def test_allowed_name_is_scanned_on_the_validated_addresses_only(db, project_a, admin, excluded_dns_range, monkeypatch):
    job, addendum = excluded_dns_range
    exclude(db, addendum, admin, make_asset(db, project_a, AssetType.NETWORK_RANGE, "198.51.100.0/24"))
    lookups: list[str] = []

    def counting(host):
        lookups.append(host)
        return ["93.184.215.9"]

    monkeypatch.setattr(nmap_module, "system_resolver", counting)
    runner = FakeRunner()
    nmap_worker(db, runner).run_once(db)
    db.refresh(job)
    assert runner.calls, job.error_message                        # it ran
    argv = runner.calls[0][1]
    assert argv[-1] == "93.184.215.9" and "a.example.com" not in argv
    assert lookups == ["a.example.com"]                           # resolved once (worker), not again by Nmap


def test_no_dns_lookup_without_address_exclusions(db, project_a, authorization, admin, asset_a, monkeypatch):
    include(db, authorization, admin, asset_a)
    approve(db, authorization, admin)
    calls: list[str] = []
    monkeypatch.setattr(nmap_module, "system_resolver", lambda host: calls.append(host) or ["93.184.215.9"])
    assert scope_service.validate_resolved_target(db, asset_a) is None
    assert calls == []


def test_nmap_pinned_addresses_are_rechecked_against_policy():
    adapter = NmapAdapter(runner=FakeRunner(), resolver=lambda h: (_ for _ in ()).throw(AssertionError("must not resolve")))
    tgt = ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.DOMAIN, target="a.example.com",
                     attributes={"pinned_addresses": "93.184.215.9"})
    args = adapter.build_arguments(tgt, adapter.validate_config({}))
    assert args[-1] == "93.184.215.9"
    from app.scanners.errors import UnsupportedTarget
    bad = ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.DOMAIN, target="a.example.com",
                     attributes={"pinned_addresses": "127.0.0.1"})
    with pytest.raises(UnsupportedTarget):
        adapter.build_arguments(bad, adapter.validate_config({}))
    junk = ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.DOMAIN, target="a.example.com",
                      attributes={"pinned_addresses": "evil.example"})
    with pytest.raises(UnsupportedTarget):
        adapter.build_arguments(junk, adapter.validate_config({}))


# K10 (2026-11-23): editing an EXCLUDED asset's target invalidates the approval.
def test_changing_an_excluded_target_invalidates_the_approval(client, db, project_a, authorization, admin, admin_headers):
    from app.models.audit_event import AuditEvent
    from app.services import scope_service as _ss
    host = make_asset(db, project_a, AssetType.IP_ADDRESS, "10.30.0.20")
    rng = make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.30.0.0/24")
    include(db, authorization, admin, host)
    exclude(db, authorization, admin, rng)
    approval = approve(db, authorization, admin)
    assert _ss.evaluate_asset(db, host).reason == "target_overlaps_exclusion"
    r = client.patch(f"/api/v1/assets/{rng.id}", json={"target": "10.30.0.0/29"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    db.expire_all()
    assert _ss.current_approval(db, authorization.id) is None                   # must be re-approved
    assert _ss.evaluate_asset(db, host).reason != "approved"
    ev = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "authorization.approval_invalidated"))
    assert ev.metadata_["approval_version"] == approval.version
    # re-approval makes the narrowed exclusion effective
    approve(db, authorization, admin)
    assert _ss.evaluate_asset(db, host).reason == "approved"


def test_unchanged_target_keeps_the_approval(client, db, project_a, authorization, admin, admin_headers):
    from app.services import scope_service as _ss
    rng = make_asset(db, project_a, AssetType.NETWORK_RANGE, "10.31.0.0/24")
    exclude(db, authorization, admin, rng)
    approve(db, authorization, admin)
    assert client.patch(f"/api/v1/assets/{rng.id}", json={"name": "renamed"}, headers=admin_headers).status_code == 200
    db.expire_all()
    assert _ss.current_approval(db, authorization.id) is not None
