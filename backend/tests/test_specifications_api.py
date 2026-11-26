"""Day 23: specification endpoints — roles, project isolation, versioning,
archival and audit.

DATABASE-BACKED. These tests request the `db`/`client` fixtures, which apply
`alembic upgrade head` to the TEST database (including the Day 23
migrations). They were written before the migration approval gate and must
not be executed until the migrations are approved for `vapt360_test`.
"""
import json

import pytest
from sqlalchemy import select

from app.models.api_specification import ApiSpecification
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import AssetType

SPEC = {"openapi": "3.0.3", "info": {"title": "Billing", "version": "1.0"}, "servers": [{"url": "https://api.example.com/v2"}, {"url": "http://legacy.example.org"}],
        "security": [{"k": []}],
        "paths": {"/invoices": {"get": {"operationId": "listInvoices", "parameters": [{"name": "limit", "in": "query", "example": "AKIAABCDEFGHIJKLMNOP"}], "responses": {"200": {"description": "ok"}}},
                                "post": {"security": [], "requestBody": {"content": {}}, "responses": {"201": {"description": "created"}}}}},
        "components": {"securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}}}


def api_asset(db, project, target="https://api.example.com/v2", name="Billing API") -> Asset:
    asset = Asset(project_id=project.id, name=name, asset_type=AssetType.API, target=target, attributes={"spec_url": "https://api.example.com/openapi.json"})
    db.add(asset)
    db.commit()
    return asset


def body(doc=SPEC, **over):
    return {"content": json.dumps(doc), "format": "json", **over}


def events(db, event_type):
    return list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type).order_by(AuditEvent.occurred_at)))


# ------------------------------------------------------------------ validate
def test_validate_returns_structured_result_and_stores_nothing(client, db, project_a, analyst_headers):
    asset = api_asset(db, project_a)
    r = client.post(f"/api/v1/assets/{asset.id}/specifications/validate", json=body(), headers=analyst_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["valid"] is True and data["operation_count"] == 2 and data["path_count"] == 1
    assert [s["comparison"] for s in data["servers"]] == ["match", "mismatch"]
    assert data["redaction_count"] >= 1 and "AKIA" not in r.text
    assert data["asset_target"] == asset.target
    assert db.scalar(select(ApiSpecification)) is None
    assert events(db, "api_spec.imported") == []


def test_validate_reports_errors_with_locations_and_refuses_external_refs(client, db, project_a, analyst_headers):
    asset = api_asset(db, project_a)
    bad = {**SPEC, "paths": {"/x": {"get": {"responses": {"200": {"$ref": "https://evil.example/x.json"}}}}}}
    r = client.post(f"/api/v1/assets/{asset.id}/specifications/validate", json=body(bad), headers=analyst_headers)
    assert r.status_code == 200 and r.json()["valid"] is False
    assert any("external" in e["message"] for e in r.json()["errors"])
    r = client.post(f"/api/v1/assets/{asset.id}/specifications/validate", json={"content": "a: 1\na: 2\n", "format": "yaml"}, headers=analyst_headers)
    assert r.status_code == 422 and "duplicate" in r.json()["detail"]["errors"][0]["message"]


def test_validate_rejects_non_api_assets_and_unknown_assets(client, db, asset_a, analyst_headers):
    r = client.post(f"/api/v1/assets/{asset_a.id}/specifications/validate", json=body(), headers=analyst_headers)
    assert r.status_code == 422 and "api assets" in r.json()["detail"]
    r = client.post("/api/v1/assets/00000000-0000-4000-8000-000000000000/specifications/validate", json=body(), headers=analyst_headers)
    assert r.status_code == 404


def test_oversized_content_is_refused_without_echoing_it(client, db, project_a, analyst_headers):
    asset = api_asset(db, project_a)
    huge = '{"openapi":"3.0.3","pad":"' + "x" * (2 * 1024 * 1024 + 100) + '"}'
    r = client.post(f"/api/v1/assets/{asset.id}/specifications/validate", json={"content": huge, "format": "json"}, headers=analyst_headers)
    assert r.status_code == 422 and "xxxxxxxxxx" not in r.text


# ------------------------------------------------------------------ import + versions
def test_import_creates_version_1_then_2_and_keeps_both(client, db, project_a, analyst_headers, analyst):
    asset = api_asset(db, project_a)
    r = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True, label="initial"), headers=analyst_headers)
    assert r.status_code == 201, r.text
    v1 = r.json()
    assert v1["version"] == 1 and v1["is_current"] is True and v1["created_by_id"] == str(analyst.id) and v1["label"] == "initial"
    assert v1["validation_status"] in ("valid", "valid_with_warnings") and v1["operation_count"] == 2
    assert "content" not in v1   # metadata only

    same = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True), headers=analyst_headers)
    assert same.status_code == 409   # identical canonical document

    changed = {**SPEC, "info": {"title": "Billing", "version": "1.1"}}
    r2 = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(changed, acknowledged=True), headers=analyst_headers)
    assert r2.status_code == 201 and r2.json()["version"] == 2 and r2.json()["is_current"] is True

    history = client.get(f"/api/v1/assets/{asset.id}/specifications", headers=analyst_headers).json()
    assert [h["version"] for h in history] == [2, 1]
    assert history[1]["is_current"] is False and history[1]["superseded_at"] is not None
    old = client.get(f"/api/v1/specifications/{v1['id']}/document", headers=analyst_headers)
    assert old.status_code == 200 and old.json()["document"]["info"]["version"] == "1.0"   # previous version still readable
    assert db.scalar(select(ApiSpecification).where(ApiSpecification.asset_id == asset.id, ApiSpecification.superseded_at.is_(None))).version == 2


def test_import_requires_acknowledgement_and_a_valid_document(client, db, project_a, analyst_headers):
    asset = api_asset(db, project_a)
    r = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(), headers=analyst_headers)
    assert r.status_code == 422 and "acknowledged" in r.json()["detail"]
    bad = {**SPEC, "openapi": "2.0"}
    r = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(bad, acknowledged=True), headers=analyst_headers)
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["path"] == "/openapi"
    assert db.scalar(select(ApiSpecification)) is None


def test_import_does_not_change_asset_target_scope_or_attributes(client, db, project_a, analyst_headers):
    asset = api_asset(db, project_a)
    before = (asset.target, dict(asset.attributes), asset.is_in_scope)
    client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True), headers=analyst_headers)
    db.refresh(asset)
    assert (asset.target, dict(asset.attributes), asset.is_in_scope) == before
    # the mismatching server did not become an asset or a scope entry
    assert db.scalar(select(Asset).where(Asset.target.like("%legacy.example.org%"))) is None


def test_document_is_stored_redacted_and_inventory_is_paginated(client, db, project_a, analyst_headers):
    asset = api_asset(db, project_a)
    sid = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True), headers=analyst_headers).json()["id"]
    doc = client.get(f"/api/v1/specifications/{sid}/document", headers=analyst_headers)
    assert doc.status_code == 200 and "AKIAABCDEFGHIJKLMNOP" not in doc.text and doc.json()["redaction_count"] >= 1
    row = db.get(ApiSpecification, sid)
    assert "AKIAABCDEFGHIJKLMNOP" not in row.content   # the submitted text is not retained anywhere
    inv = client.get(f"/api/v1/specifications/{sid}/inventory?limit=1&offset=1", headers=analyst_headers).json()
    assert inv["total"] == 2 and len(inv["items"]) == 1 and inv["items"][0]["method"] == "POST" and inv["items"][0]["security"] == "none"


# ------------------------------------------------------------------ roles and isolation
def test_viewer_reads_specifications_but_cannot_write(client, db, project_a, viewer_headers, analyst_headers):
    """Task 4 (2026-11-25): a viewer member reads; every write is refused."""
    asset = api_asset(db, project_a)
    sid = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True), headers=analyst_headers).json()["id"]
    for path in (f"/api/v1/assets/{asset.id}/specifications", f"/api/v1/specifications/{sid}",
                 f"/api/v1/specifications/{sid}/document", f"/api/v1/specifications/{sid}/inventory"):
        assert client.get(path, headers=viewer_headers).status_code == 200, path
    for path in (f"/api/v1/assets/{asset.id}/specifications/validate", f"/api/v1/assets/{asset.id}/specifications"):
        r = client.post(path, json=body(acknowledged=True), headers=viewer_headers)
        assert r.status_code == 403, (path, r.status_code)
    assert client.post(f"/api/v1/specifications/{sid}/archive", json={"reason": "cleanup"}, headers=viewer_headers).status_code == 403
    assert client.post(f"/api/v1/assets/{asset.id}/specifications/validate", json=body()).status_code == 401


def test_archive_is_admin_only_logical_and_audited(client, db, project_a, analyst_headers, admin_headers, admin):
    asset = api_asset(db, project_a)
    sid = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True), headers=analyst_headers).json()["id"]
    assert client.post(f"/api/v1/specifications/{sid}/archive", json={"reason": "superseded by contract"}, headers=analyst_headers).status_code == 403
    r = client.post(f"/api/v1/specifications/{sid}/archive", json={"reason": "superseded by contract"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["archived_at"] and r.json()["archive_reason"] == "superseded by contract" and r.json()["is_current"] is False
    assert db.get(ApiSpecification, sid) is not None   # never physically deleted
    assert client.get(f"/api/v1/assets/{asset.id}/specifications", headers=analyst_headers).json() == []
    assert len(client.get(f"/api/v1/assets/{asset.id}/specifications?include_archived=true", headers=analyst_headers).json()) == 1
    assert client.post(f"/api/v1/specifications/{sid}/archive", json={"reason": "again"}, headers=admin_headers).status_code == 409
    ev = events(db, "api_spec.archived")
    assert len(ev) == 1 and ev[0].actor_id == admin.id and ev[0].metadata_["version"] == 1


def test_cross_project_reads_are_not_possible_through_another_asset(client, db, project_a, project_b, analyst_headers):
    a = api_asset(db, project_a)
    b = api_asset(db, project_b, target="https://api-b.example.com", name="B API")
    sid_a = client.post(f"/api/v1/assets/{a.id}/specifications", json=body(acknowledged=True), headers=analyst_headers).json()["id"]
    assert client.get(f"/api/v1/assets/{b.id}/specifications", headers=analyst_headers).json() == []
    spec = db.get(ApiSpecification, sid_a)
    assert spec.project_id == project_a.id
    # Tampered row (project mismatch) is treated as not found rather than served.
    spec.project_id = project_b.id
    db.commit()
    assert client.get(f"/api/v1/specifications/{sid_a}", headers=analyst_headers).status_code == 404


# ------------------------------------------------------------------ audit
def test_import_and_replace_are_audited_without_content_or_secrets(client, db, project_a, analyst_headers, analyst):
    asset = api_asset(db, project_a)
    client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True), headers=analyst_headers)
    client.post(f"/api/v1/assets/{asset.id}/specifications", json=body({**SPEC, "info": {"title": "Billing", "version": "2"}}, acknowledged=True), headers=analyst_headers)
    imported = events(db, "api_spec.imported")
    replaced = events(db, "api_spec.replaced")
    assert len(imported) == 1 and len(replaced) == 1
    for ev in imported + replaced:
        assert ev.actor_id == analyst.id and ev.project_id == project_a.id and ev.asset_id == asset.id
        dumped = json.dumps(ev.metadata_)
        assert "AKIA" not in dumped and "paths" not in dumped and "/invoices" not in dumped
        assert ev.metadata_["operation_count"] == 2 and len(ev.metadata_["content_sha256"]) == 64
    assert replaced[0].metadata_["previous_version"] == 1 and replaced[0].metadata_["version"] == 2


def test_spec_url_attribute_is_never_fetched(client, db, project_a, analyst_headers, monkeypatch):
    import socket
    def boom(*a, **k):
        raise AssertionError("network access during import")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    asset = api_asset(db, project_a)
    assert asset.attributes["spec_url"]
    r = client.post(f"/api/v1/assets/{asset.id}/specifications", json=body(acknowledged=True), headers=analyst_headers)
    assert r.status_code == 201


@pytest.mark.parametrize("payload", [{"content": "{}", "format": "xml"}, {"format": "json"}, {"content": "{}", "label": "x" * 101}, {"content": "{}", "extra": 1}])
def test_request_schema_is_closed(client, db, project_a, analyst_headers, payload):
    asset = api_asset(db, project_a)
    assert client.post(f"/api/v1/assets/{asset.id}/specifications/validate", json=payload, headers=analyst_headers).status_code == 422
