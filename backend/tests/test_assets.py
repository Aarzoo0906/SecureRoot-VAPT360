import uuid

import pytest

from app.models.asset import Asset
from app.models.client import Client
from app.models.enums import AssetType, ScanModule
from app.models.project import Project
from app.models.scan_job import ScanJob

ASSETS = "/api/v1/assets"


def project_assets(project_id) -> str:
    return f"/api/v1/projects/{project_id}/assets"


EXPECTED_KEYS = {
    "id", "project_id", "name", "asset_type", "target", "description",
    "attributes", "is_in_scope", "created_at", "updated_at",
    # Phase 2 completion (migration b6d8f0a2c4e6): contextual-risk inputs, null = unknown.
    "criticality", "exposure",
}

DOMAIN = {"name": "Shop", "asset_type": "domain", "target": "Shop.Example.COM."}
IP = {"name": "Edge", "asset_type": "ip_address", "target": "203.0.113.10"}
CIDR = {"name": "LAN", "asset_type": "network_range", "target": "10.20.0.0/24"}
API = {"name": "Orders API", "asset_type": "api", "target": "https://api.example.com/v2",
       "attributes": {"spec_url": "https://api.example.com/openapi.json"}}
MOBILE = {"name": "Banking app", "asset_type": "mobile_application", "target": "com.example.banking",
          "attributes": {"platform": "Android", "file_name": "banking-1.4.2.apk", "version": "1.4.2"}}
CLOUD = {"name": "Prod AWS", "asset_type": "cloud_account", "target": "123456789012",
         "attributes": {"provider": "aws", "region": "ap-south-1"}}


@pytest.fixture
def project(db, admin) -> Project:
    client = Client(name="Asset Co", created_by_id=admin.id)
    db.add(client)
    db.flush()
    p = Project(client_id=client.id, name="Inventory project", created_by_id=admin.id)
    db.add(p)
    db.commit()
    return p


@pytest.fixture
def asset(db, project) -> Asset:
    a = Asset(project_id=project.id, name="Existing", asset_type=AssetType.DOMAIN,
              target="existing.example.com")
    db.add(a)
    db.commit()
    return a


def _create(client, project, body, headers):
    return client.post(project_assets(project.id), json=body, headers=headers)


# 1-6. One of each category ---------------------------------------------------
def test_create_domain_normalised(client, project, admin_headers):
    r = _create(client, project, DOMAIN, admin_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert set(body) == EXPECTED_KEYS
    assert body["target"] == "shop.example.com"
    assert body["project_id"] == str(project.id)
    assert body["attributes"] == {}


def test_create_ip_v4_and_v6(client, project, admin_headers):
    assert _create(client, project, IP, admin_headers).status_code == 201
    r = _create(client, project, {**IP, "name": "v6", "target": "2001:DB8:0:0::1"}, admin_headers)
    assert r.status_code == 201
    assert r.json()["target"] == "2001:db8::1"


def test_create_cidr_v4_and_v6(client, project, admin_headers):
    r = _create(client, project, CIDR, admin_headers)
    assert r.status_code == 201 and r.json()["target"] == "10.20.0.0/24"
    r6 = _create(client, project, {**CIDR, "name": "v6", "target": "2001:db8::/32"}, admin_headers)
    assert r6.status_code == 201 and r6.json()["target"] == "2001:db8::/32"


def test_create_api(client, project, admin_headers):
    r = _create(client, project, API, admin_headers)
    assert r.status_code == 201, r.text
    assert r.json()["attributes"]["spec_url"] == "https://api.example.com/openapi.json"
    # HTTP is permitted for internal lab targets.
    r2 = _create(client, project, {**API, "name": "Lab", "target": "http://10.0.0.5:8080/api"}, admin_headers)
    assert r2.status_code == 201


def test_create_mobile(client, project, admin_headers):
    r = _create(client, project, MOBILE, admin_headers)
    assert r.status_code == 201, r.text
    assert r.json()["attributes"] == {"platform": "android", "file_name": "banking-1.4.2.apk", "version": "1.4.2"}


def test_cloud_asset_types_are_retired(client, project, admin_headers):
    # 2026-11-23: cloud categories removed; these types can no longer be created.
    for body in (CLOUD, {"name": "K8s", "asset_type": "kubernetes_cluster", "target": "cluster-1"}):
        r = _create(client, project, body, admin_headers)
        assert r.status_code == 422, r.text

def test_registration_does_not_approve_or_create_scans(client, db, project, admin_headers):
    r = _create(client, project, DOMAIN, admin_headers)
    assert r.status_code == 201
    assert r.json()["is_in_scope"] is False
    stored = db.get(Asset, uuid.UUID(r.json()["id"]))
    assert stored.is_in_scope is False
    assert db.query(ScanJob).filter_by(asset_id=stored.id).count() == 0


def test_is_in_scope_not_writable(client, project, asset, admin_headers):
    assert _create(client, project, {**DOMAIN, "is_in_scope": True}, admin_headers).status_code == 422
    assert client.patch(f"{ASSETS}/{asset.id}", json={"is_in_scope": True}, headers=admin_headers).status_code == 422


# 7-9. Roles --------------------------------------------------------------------
def test_analyst_cannot_create(client, project, analyst_headers):
    assert _create(client, project, DOMAIN, analyst_headers).status_code == 403


def test_analyst_lists_and_reads(client, project, asset, analyst_headers):
    listing = client.get(project_assets(project.id), headers=analyst_headers)
    assert listing.status_code == 200
    assert [a["id"] for a in listing.json()] == [str(asset.id)]
    detail = client.get(f"{ASSETS}/{asset.id}", headers=analyst_headers)
    assert detail.status_code == 200 and set(detail.json()) == EXPECTED_KEYS


# 10-11. Updates -----------------------------------------------------------------
def test_admin_partial_update(client, asset, admin_headers):
    r = client.patch(f"{ASSETS}/{asset.id}", json={"description": "Customer portal"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["description"] == "Customer portal"
    assert r.json()["target"] == "existing.example.com"  # untouched

    r2 = client.patch(f"{ASSETS}/{asset.id}", json={"target": "NEW.example.com"}, headers=admin_headers)
    assert r2.status_code == 200 and r2.json()["target"] == "new.example.com"


def test_update_revalidates_against_stored_type(client, asset, admin_headers):
    bad = client.patch(f"{ASSETS}/{asset.id}", json={"target": "10.0.0.1"}, headers=admin_headers)
    assert bad.status_code == 422  # a domain asset cannot take an IP target
    assert client.patch(f"{ASSETS}/{asset.id}", json={"asset_type": "ip_address"}, headers=admin_headers).status_code == 422
    assert client.patch(f"{ASSETS}/{asset.id}", json={}, headers=admin_headers).status_code == 422


def test_update_attributes_validated(client, db, project, admin_headers):
    created = _create(client, project, MOBILE, admin_headers).json()
    bad = client.patch(f"{ASSETS}/{created['id']}", json={"attributes": {"platform": "windows"}}, headers=admin_headers)
    assert bad.status_code == 422
    ok = client.patch(f"{ASSETS}/{created['id']}", json={"attributes": {"platform": "ios", "file_name": "app.ipa"}}, headers=admin_headers)
    assert ok.status_code == 200 and ok.json()["attributes"] == {"platform": "ios", "file_name": "app.ipa"}


def test_analyst_cannot_update(client, asset, analyst_headers):
    assert client.patch(f"{ASSETS}/{asset.id}", json={"name": "x"}, headers=analyst_headers).status_code == 403


# 12-13. Deletion ----------------------------------------------------------------
def test_delete_without_history(client, db, asset, admin_headers):
    r = client.delete(f"{ASSETS}/{asset.id}", headers=admin_headers)
    assert r.status_code == 204 and r.content == b""
    assert db.get(Asset, asset.id) is None


def test_delete_with_history_rejected(client, db, project, asset, admin_headers):
    db.add(ScanJob(project_id=project.id, asset_id=asset.id, module=ScanModule.WEB, scanner="zap-baseline"))
    db.commit()
    r = client.delete(f"{ASSETS}/{asset.id}", headers=admin_headers)
    assert r.status_code == 409
    assert "assessment history" in r.json()["detail"]
    assert db.get(Asset, asset.id) is not None
    assert db.query(ScanJob).filter_by(asset_id=asset.id).count() == 1


def test_analyst_cannot_delete(client, asset, analyst_headers):
    assert client.delete(f"{ASSETS}/{asset.id}", headers=analyst_headers).status_code == 403


# 14-16. Missing / invalid ids -------------------------------------------------
def test_missing_project_404(client, admin_headers):
    missing = uuid.uuid4()
    assert client.post(project_assets(missing), json=DOMAIN, headers=admin_headers).status_code == 404
    assert client.get(project_assets(missing), headers=admin_headers).status_code == 404


def test_missing_asset_404(client, admin_headers):
    missing = uuid.uuid4()
    assert client.get(f"{ASSETS}/{missing}", headers=admin_headers).status_code == 404
    assert client.patch(f"{ASSETS}/{missing}", json={"name": "x"}, headers=admin_headers).status_code == 404
    assert client.delete(f"{ASSETS}/{missing}", headers=admin_headers).status_code == 404


def test_invalid_uuid_422(client, admin_headers):
    assert client.get(f"{ASSETS}/nope", headers=admin_headers).status_code == 422
    assert client.get(project_assets("nope"), headers=admin_headers).status_code == 422


# 17-21. Validation per type -----------------------------------------------------
@pytest.mark.parametrize("target", [
    "https://shop.example.com", "shop.example.com/path", "shop.example.com:443",
    "*.example.com", "-bad.example.com", "localhost", "example", "192.168.1.1", "a@b.example.com",
])
def test_invalid_domains_rejected(client, project, admin_headers, target):
    assert _create(client, project, {**DOMAIN, "target": target}, admin_headers).status_code == 422


@pytest.mark.parametrize("target", ["256.1.1.1", "10.0.0", "2001:db8::zzz", "10.0.0.0/24", "example.com"])
def test_invalid_ips_rejected(client, project, admin_headers, target):
    assert _create(client, project, {**IP, "target": target}, admin_headers).status_code == 422


@pytest.mark.parametrize("target", ["10.0.0.1/24", "10.0.0.0/33", "10.0.0.0", "2001:db8::1/32", "abc/24"])
def test_invalid_cidrs_rejected(client, project, admin_headers, target):
    assert _create(client, project, {**CIDR, "target": target}, admin_headers).status_code == 422


@pytest.mark.parametrize("target", [
    "ftp://api.example.com", "api.example.com/v2", "https://user:pw@api.example.com",
    "https://api.example.com/#frag", "https://api.example.com:99999", "https://", "javascript:alert(1)",
])
def test_invalid_api_urls_rejected(client, project, admin_headers, target):
    assert _create(client, project, {**API, "target": target, "attributes": {}}, admin_headers).status_code == 422


def test_invalid_api_spec_url_rejected(client, project, admin_headers):
    body = {**API, "attributes": {"spec_url": "file:///etc/passwd"}}
    assert _create(client, project, body, admin_headers).status_code == 422


@pytest.mark.parametrize("attrs, target", [
    ({"platform": "android", "file_name": "../../etc/passwd"}, "com.example.app"),
    ({"platform": "android", "file_name": "C:\\apps\\bank.apk"}, "com.example.app"),
    ({"platform": "android", "file_name": "bank.exe"}, "com.example.app"),
    ({"platform": "blackberry"}, "com.example.app"),
    ({}, "com.example.app"),
    ({"platform": "ios"}, "not a package"),
])
def test_invalid_mobile_rejected(client, project, admin_headers, attrs, target):
    body = {**MOBILE, "attributes": attrs, "target": target}
    assert _create(client, project, body, admin_headers).status_code == 422


def test_reserved_types_not_registrable(client, project, admin_headers):
    for t in ("host", "kubernetes_cluster", "cloud_account", "other", "server"):
        r = _create(client, project, {"name": "x", "asset_type": t, "target": "x.example.com"}, admin_headers)
        assert r.status_code == 422, t


# 22-23. Unexpected / injected fields -----------------------------------------
def test_unexpected_fields_rejected(client, project, admin_headers):
    for extra in ({"id": str(uuid.uuid4())}, {"created_at": "2026-01-01T00:00:00Z"}, {"bogus": 1}):
        assert _create(client, project, {**DOMAIN, **extra}, admin_headers).status_code == 422, extra


def test_body_project_id_rejected(client, db, project, admin_headers):
    other = Project(client_id=project.client_id, name="Other project")
    db.add(other)
    db.commit()
    r = _create(client, project, {**DOMAIN, "project_id": str(other.id)}, admin_headers)
    assert r.status_code == 422


def test_secret_like_attributes_rejected(client, project, admin_headers):
    for key in ("api_key", "aws_secret_access_key", "password", "access_token"):
        body = {**MOBILE, "attributes": {"platform": "android", key: "AKIA..."}}
        assert _create(client, project, body, admin_headers).status_code == 422, key


def test_attribute_limits(client, project, admin_headers):
    too_many = {f"k{i}": "v" for i in range(21)}
    assert _create(client, project, {**DOMAIN, "attributes": too_many}, admin_headers).status_code == 422
    nested = {"nested": {"a": 1}}
    assert _create(client, project, {**DOMAIN, "attributes": nested}, admin_headers).status_code == 422
    long_value = {"note": "x" * 501}
    assert _create(client, project, {**DOMAIN, "attributes": long_value}, admin_headers).status_code == 422


# Duplicates --------------------------------------------------------------------
def test_duplicate_target_in_project_conflict(client, db, project, asset, admin_headers):
    dup = _create(client, project, {**DOMAIN, "target": "EXISTING.example.com"}, admin_headers)
    assert dup.status_code == 409
    other = Project(client_id=project.client_id, name="Other project")
    db.add(other)
    db.commit()
    assert _create(client, other, {**DOMAIN, "target": "existing.example.com"}, admin_headers).status_code == 201


# 24-25. Exposure and authentication -------------------------------------------
def test_responses_do_not_expose_sensitive_data(client, project, asset, admin_headers):
    text = client.get(f"{ASSETS}/{asset.id}", headers=admin_headers).text
    assert "password" not in text and "@example.com" not in text and "created_by" not in text


def test_unauthenticated_401(client, project, asset):
    assert client.get(project_assets(project.id)).status_code == 401
    assert client.post(project_assets(project.id), json=DOMAIN).status_code == 401
    assert client.get(f"{ASSETS}/{asset.id}").status_code == 401
    assert client.patch(f"{ASSETS}/{asset.id}", json={"name": "x"}).status_code == 401
    assert client.delete(f"{ASSETS}/{asset.id}").status_code == 401


# Day 12: web applications are registrable (URL target) ------------------------
def test_create_web_application(client, project, admin_headers):
    r = _create(client, project, {"name": "Shop", "asset_type": "web_application", "target": "https://shop.example.com/app"}, admin_headers)
    assert r.status_code == 201, r.text
    assert r.json()["target"] == "https://shop.example.com/app" and r.json()["is_in_scope"] is False
    for bad in ("shop.example.com", "ftp://shop.example.com", "https://user:pw@shop.example.com",
                "https://shop.example.com/#frag", "https://shop.example.com:99999"):
        assert _create(client, project, {"name": "x", "asset_type": "web_application", "target": bad}, admin_headers).status_code == 422, bad


# K9 (2026-11-20): asset create/update are audited ---------------------------

def _asset_events(db, asset_id, event_type):
    from sqlalchemy import select
    from app.models.audit_event import AuditEvent
    db.expire_all()
    return list(db.scalars(select(AuditEvent).where(AuditEvent.asset_id == asset_id,
                                                     AuditEvent.event_type == event_type)
                           .order_by(AuditEvent.occurred_at)))


def test_create_asset_records_audit_event_with_actor(client, db, project, admin, admin_headers):
    r = _create(client, project, CIDR, admin_headers)
    assert r.status_code == 201
    events = _asset_events(db, uuid.UUID(r.json()["id"]), "asset.created")
    assert len(events) == 1
    e = events[0]
    assert e.actor_type == "user" and e.actor_id == admin.id and e.outcome == "success"
    assert e.project_id == project.id
    assert e.metadata_["target"] == "10.20.0.0/24" and e.metadata_["asset_type"] == "network_range"


def test_update_target_records_before_and_after(client, db, project, admin, admin_headers):
    created = _create(client, project, CIDR, admin_headers).json()
    r = client.patch(f"/api/v1/assets/{created['id']}", json={"target": "10.20.0.0/29"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["target"] == "10.20.0.0/29"
    events = _asset_events(db, uuid.UUID(created["id"]), "asset.updated")
    assert len(events) == 1
    meta = events[0].metadata_
    assert meta["changed_fields"] == "target"
    assert meta["target_before"] == "10.20.0.0/24" and meta["target_after"] == "10.20.0.0/29"
    assert events[0].actor_id == admin.id and events[0].project_id == project.id


def test_noop_update_records_nothing(client, db, project, admin_headers):
    created = _create(client, project, CIDR, admin_headers).json()
    r = client.patch(f"/api/v1/assets/{created['id']}", json={"target": "10.20.0.0/24", "name": CIDR["name"]},
                     headers=admin_headers)
    assert r.status_code == 200
    assert _asset_events(db, uuid.UUID(created["id"]), "asset.updated") == []


def test_rejected_update_records_nothing_and_keeps_target(client, db, project, admin_headers, analyst_headers):
    created = _create(client, project, CIDR, admin_headers).json()
    bad = client.patch(f"/api/v1/assets/{created['id']}", json={"target": "not a range"}, headers=admin_headers)
    assert bad.status_code == 422
    denied = client.patch(f"/api/v1/assets/{created['id']}", json={"target": "10.20.0.0/29"}, headers=analyst_headers)
    assert denied.status_code == 403                     # still admin-only
    assert _asset_events(db, uuid.UUID(created["id"]), "asset.updated") == []
    assert client.get(f"/api/v1/assets/{created['id']}", headers=admin_headers).json()["target"] == "10.20.0.0/24"


def test_existing_history_is_untouched_by_an_update(client, db, project, admin_headers):
    created = _create(client, project, CIDR, admin_headers).json()
    first = _asset_events(db, uuid.UUID(created["id"]), "asset.created")
    client.patch(f"/api/v1/assets/{created['id']}", json={"name": "LAN renamed"}, headers=admin_headers)
    again = _asset_events(db, uuid.UUID(created["id"]), "asset.created")
    assert [(e.id, e.detail, e.metadata_) for e in again] == [(e.id, e.detail, e.metadata_) for e in first]


def test_risk_context_is_admin_managed_validated_and_resettable(client, project, asset, admin_headers, analyst_headers):
    """Phase 2 completion: criticality/exposure through the existing asset API (admin only), unknown by default."""
    body = client.get(f"/api/v1/assets/{asset.id}", headers=admin_headers).json()
    assert (body["criticality"], body["exposure"]) == (None, None)
    r = client.patch(f"/api/v1/assets/{asset.id}", json={"criticality": "critical", "exposure": "internet_facing"}, headers=admin_headers)
    assert r.status_code == 200 and (r.json()["criticality"], r.json()["exposure"]) == ("critical", "internet_facing")
    for bad in ({"criticality": "extreme"}, {"exposure": "dmz"}, {"criticality": 3}):
        assert client.patch(f"/api/v1/assets/{asset.id}", json=bad, headers=admin_headers).status_code == 422
    assert client.patch(f"/api/v1/assets/{asset.id}", json={"criticality": "low"}, headers=analyst_headers).status_code == 403
    r = client.patch(f"/api/v1/assets/{asset.id}", json={"criticality": None}, headers=admin_headers)
    assert r.status_code == 200 and (r.json()["criticality"], r.json()["exposure"]) == (None, "internet_facing")
    created = client.post(f"/api/v1/projects/{project.id}/assets", json={"name": "ctx", "asset_type": "domain",
                          "target": "ctx.example.com", "exposure": "isolated"}, headers=admin_headers)
    assert created.status_code == 201 and (created.json()["criticality"], created.json()["exposure"]) == (None, "isolated")
