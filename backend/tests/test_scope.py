import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.models.enums import AuthorizationStatus, ScanModule, ScopeDecision
from app.models.scan_job import ScanJob
from app.models.scope import ScopeApproval, ScopeEntry
from app.schemas.authorization import AuthorizationCreate
from app.schemas.scope import ScopeEntryCreate
from app.services import authorization_service, scope_service
from app.services.exceptions import ScanNotAuthorized
from tests.conftest import authorization_body

AUTHS = "/api/v1/authorizations"


def scope_url(authorization_id) -> str:
    return f"{AUTHS}/{authorization_id}/scope"


def approve_url(authorization_id) -> str:
    return f"{AUTHS}/{authorization_id}/approve"


def status_url(asset_id, module: str | None = None) -> str:
    url = f"/api/v1/assets/{asset_id}/authorization-status"
    return f"{url}?module={module}" if module else url


def include(asset, reason=None) -> dict:
    body = {"asset_id": str(asset.id), "decision": "included"}
    if reason:
        body["reason"] = reason
    return body


def exclude(asset, reason="Production database host, out of contract") -> dict:
    return {"asset_id": str(asset.id), "decision": "excluded", "reason": reason}


# --------------------------------------------------------------------------
# Scope entries (10-15)
# --------------------------------------------------------------------------
def test_admin_adds_included_entry(client, authorization, asset_a, admin, admin_headers):
    r = client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["decision"] == "included"
    assert body["asset_id"] == str(asset_a.id)
    assert body["project_id"] == str(asset_a.project_id)
    assert body["asset_target"] == "a.example.com" and body["asset_type"] == "domain"
    assert body["created_by_id"] == str(admin.id)
    assert body["reason"] is None


def test_admin_adds_excluded_entry_with_reason(client, authorization, asset_a, admin_headers):
    r = client.post(scope_url(authorization.id), json=exclude(asset_a), headers=admin_headers)
    assert r.status_code == 201, r.text
    assert r.json()["reason"] == "Production database host, out of contract"


def test_exclusion_requires_reason(client, authorization, asset_a, admin_headers):
    body = {"asset_id": str(asset_a.id), "decision": "excluded"}
    assert client.post(scope_url(authorization.id), json=body, headers=admin_headers).status_code == 422
    body["reason"] = "   "
    assert client.post(scope_url(authorization.id), json=body, headers=admin_headers).status_code == 422


def test_analyst_cannot_modify_scope(client, authorization, asset_a, analyst_headers, admin_headers):
    assert client.post(scope_url(authorization.id), json=include(asset_a), headers=analyst_headers).status_code == 403
    entry = client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers).json()
    assert client.delete(f"{scope_url(authorization.id)}/{entry['id']}", headers=analyst_headers).status_code == 403
    assert client.post(approve_url(authorization.id), headers=analyst_headers).status_code == 403


def test_analyst_can_read_scope(client, authorization, asset_a, analyst_headers, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    r = client.get(scope_url(authorization.id), headers=analyst_headers)
    assert r.status_code == 200 and len(r.json()) == 1
    assert client.get(status_url(asset_a.id), headers=analyst_headers).status_code == 200
    assert client.get(f"{AUTHS}/{authorization.id}/approvals", headers=analyst_headers).status_code == 200


def test_asset_from_other_project_rejected(client, authorization, asset_b, admin_headers):
    r = client.post(scope_url(authorization.id), json=include(asset_b), headers=admin_headers)
    assert r.status_code == 422
    assert "different project" in r.json()["detail"]


def test_cross_project_entry_rejected_by_database(db, authorization, asset_b, admin):
    """Even bypassing the service, the composite FKs refuse a cross-project row."""
    db.add(ScopeEntry(
        authorization_id=authorization.id, asset_id=asset_b.id, project_id=authorization.project_id,
        decision=ScopeDecision.INCLUDED, created_by_id=admin.id,
    ))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()
    db.add(ScopeEntry(
        authorization_id=authorization.id, asset_id=asset_b.id, project_id=asset_b.project_id,
        decision=ScopeDecision.INCLUDED, created_by_id=admin.id,
    ))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()


def test_duplicate_entries_rejected(client, authorization, asset_a, admin_headers):
    assert client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers).status_code == 201
    assert client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers).status_code == 409
    # The opposite decision for the same asset is also a duplicate: no
    # ambiguous include+exclude pairs inside one authorization.
    assert client.post(scope_url(authorization.id), json=exclude(asset_a), headers=admin_headers).status_code == 409


def test_unknown_asset_or_authorization_404(client, authorization, asset_a, admin_headers):
    assert client.post(scope_url(authorization.id), json=include(type("A", (), {"id": uuid.uuid4()})()), headers=admin_headers).status_code == 404
    assert client.post(scope_url(uuid.uuid4()), json=include(asset_a), headers=admin_headers).status_code == 404
    assert client.get(scope_url(uuid.uuid4()), headers=admin_headers).status_code == 404
    assert client.delete(f"{scope_url(authorization.id)}/{uuid.uuid4()}", headers=admin_headers).status_code == 404
    assert client.get(status_url(uuid.uuid4()), headers=admin_headers).status_code == 404


def test_entry_cannot_specify_project(client, authorization, asset_a, admin_headers):
    body = {**include(asset_a), "project_id": str(uuid.uuid4())}
    assert client.post(scope_url(authorization.id), json=body, headers=admin_headers).status_code == 422


def test_entry_belongs_to_its_authorization(client, db, project_a, authorization, asset_a, admin, admin_headers):
    other = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="OTHER")), admin
    )
    entry = client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers).json()
    assert client.delete(f"{scope_url(other.id)}/{entry['id']}", headers=admin_headers).status_code == 404
    assert client.delete(f"{scope_url(authorization.id)}/{entry['id']}", headers=admin_headers).status_code == 204
    assert client.get(scope_url(authorization.id), headers=admin_headers).json() == []


# --------------------------------------------------------------------------
# Approval (22, 23, versioning, audit)
# --------------------------------------------------------------------------
def test_approval_records_approver_and_time(client, authorization, asset_a, admin, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    before = datetime.now(UTC)
    r = client.post(approve_url(authorization.id), headers=admin_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["version"] == 1
    assert body["approved_by_id"] == str(admin.id)
    assert body["approved_by_name"] == admin.full_name
    approved_at = datetime.fromisoformat(body["approved_at"])
    assert approved_at.tzinfo is not None
    assert before - timedelta(seconds=5) <= approved_at <= datetime.now(UTC) + timedelta(seconds=5)
    assert body["is_current"] is True and body["invalidated_at"] is None
    assert body["entries_snapshot"] == [{
        "entry_id": body["entries_snapshot"][0]["entry_id"],
        "asset_id": str(asset_a.id), "asset_type": "domain", "target": "a.example.com",
        "decision": "included", "reason": None,
    }]
    assert body["authorization_snapshot"]["reference"] == "SOW-2026-001"
    auth = client.get(f"{AUTHS}/{authorization.id}", headers=admin_headers).json()
    assert auth["current_approval_id"] == body["id"] and auth["current_approval_version"] == 1


def test_approval_cannot_be_requested_with_body_fields(client, authorization, asset_a, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    # The endpoint takes no body; approver and time are server-assigned.
    r = client.post(approve_url(authorization.id), json={"approved_by_id": str(uuid.uuid4())}, headers=admin_headers)
    assert r.status_code == 201
    assert r.json()["approved_by_id"] != str(uuid.uuid4())


def test_unauthorized_approval_rejected(client, authorization, asset_a, admin_headers, analyst_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    assert client.post(approve_url(authorization.id), headers=analyst_headers).status_code == 403
    assert client.post(approve_url(authorization.id)).status_code == 401


def test_approve_requires_active_and_entries(client, db, project_a, admin, admin_headers, asset_a):
    draft = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(status="draft")), admin
    )
    assert client.post(approve_url(draft.id), headers=admin_headers).status_code == 409  # not active
    client.patch(f"{AUTHS}/{draft.id}", json={"status": "active"}, headers=admin_headers)
    assert client.post(approve_url(draft.id), headers=admin_headers).status_code == 409  # no entries
    client.post(scope_url(draft.id), json=include(asset_a), headers=admin_headers)
    assert client.post(approve_url(draft.id), headers=admin_headers).status_code == 201
    assert client.post(approve_url(draft.id), headers=admin_headers).status_code == 409  # unchanged


def test_expired_authorization_cannot_be_approved(client, db, project_a, asset_a, admin, admin_headers):
    now = datetime.now(UTC)
    expired = authorization_service.create_authorization(
        db, project_a.id,
        AuthorizationCreate(**authorization_body(
            valid_from=(now - timedelta(days=10)).isoformat(), valid_until=(now - timedelta(days=1)).isoformat()
        )), admin,
    )
    client.post(scope_url(expired.id), json=include(asset_a), headers=admin_headers)
    r = client.post(approve_url(expired.id), headers=admin_headers)
    assert r.status_code == 409 and "expired" in r.json()["detail"]


def test_scope_changes_invalidate_and_version_approvals(client, db, authorization, asset_a, asset_a2, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    v1 = client.post(approve_url(authorization.id), headers=admin_headers).json()

    # Adding an entry invalidates v1.
    entry2 = client.post(scope_url(authorization.id), json=exclude(asset_a2), headers=admin_headers).json()
    status = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert status["approved"] is False and status["reason"] == "approval_invalidated"
    assert "scope_entry_added" in status["detail"]

    v2 = client.post(approve_url(authorization.id), headers=admin_headers).json()
    assert v2["version"] == 2 and len(v2["entries_snapshot"]) == 2

    # Removing an entry invalidates v2.
    assert client.delete(f"{scope_url(authorization.id)}/{entry2['id']}", headers=admin_headers).status_code == 204
    history = client.get(f"{AUTHS}/{authorization.id}/approvals", headers=admin_headers).json()
    assert [h["version"] for h in history] == [2, 1]
    assert history[0]["invalidation_reason"] == "scope_entry_removed"
    assert history[1]["invalidation_reason"] == "scope_entry_added"
    assert all(h["is_current"] is False for h in history)
    # v1 still says what it said.
    assert history[1]["id"] == v1["id"] and history[1]["entries_snapshot"] == v1["entries_snapshot"]


def test_only_one_current_approval_per_authorization(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin)
    first = scope_service.approve_scope(db, authorization.id, admin)
    db.add(ScopeApproval(
        authorization_id=authorization.id, version=99, approved_by_id=admin.id,
        approved_by_name=admin.full_name, approved_by_email=admin.email,
        authorization_snapshot={}, entries_snapshot=[],
    ))
    with pytest.raises(IntegrityError):
        db.flush()
    db.rollback()
    assert scope_service.current_approval(db, authorization.id).id == first.id


def test_revoked_authorization_scope_is_frozen(client, db, authorization, asset_a, admin, admin_headers):
    entry = client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers).json()
    client.post(approve_url(authorization.id), headers=admin_headers)
    client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "ended"}, headers=admin_headers)
    assert client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers).status_code == 409
    assert client.delete(f"{scope_url(authorization.id)}/{entry['id']}", headers=admin_headers).status_code == 409
    assert client.post(approve_url(authorization.id), headers=admin_headers).status_code == 409
    # History survives revocation.
    history = client.get(f"{AUTHS}/{authorization.id}/approvals", headers=admin_headers).json()
    assert len(history) == 1 and history[0]["invalidation_reason"] == "authorization_revoked"
    assert client.get(scope_url(authorization.id), headers=admin_headers).json()[0]["id"] == entry["id"]


# --------------------------------------------------------------------------
# Validation for scanning (16-21, 24)
# --------------------------------------------------------------------------
def test_registration_alone_does_not_authorize(client, db, asset_a, admin_headers):
    r = client.get(status_url(asset_a.id), headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["approved"] is False and body["reason"] == "no_authorization"
    assert body["authorization_id"] is None and body["evaluations"] == []
    with pytest.raises(ScanNotAuthorized) as exc:
        scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.WEB)
    assert exc.value.reason == "no_authorization"
    assert asset_a.is_in_scope is False


def test_asset_not_listed_is_rejected(client, authorization, asset_a, admin_headers):
    body = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert body["approved"] is False and body["reason"] == "not_in_scope"
    assert body["evaluations"][0]["outcome"] == "not_listed"


def test_unapproved_scope_rejected(client, db, authorization, asset_a, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    body = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert body["approved"] is False and body["reason"] == "not_approved"
    assert body["authorization_id"] == str(authorization.id)
    db.refresh(asset_a)
    assert asset_a.is_in_scope is False


def test_approved_included_asset_passes(client, db, authorization, asset_a, admin, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    approval = client.post(approve_url(authorization.id), headers=admin_headers).json()
    body = client.get(status_url(asset_a.id, "web"), headers=admin_headers).json()
    assert body["approved"] is True and body["reason"] == "approved"
    assert body["authorization_id"] == str(authorization.id)
    assert body["authorization_reference"] == "SOW-2026-001"
    assert body["approval_id"] == approval["id"] and body["approval_version"] == 1
    assert body["approved_by_id"] == str(admin.id)
    assert body["scan_module"] == "web"
    decision = scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.WEB)
    assert decision.approved and decision.approval_version == 1
    db.refresh(asset_a)
    assert asset_a.is_in_scope is True


def test_excluded_asset_rejected(client, db, authorization, asset_a, admin_headers):
    client.post(scope_url(authorization.id), json=exclude(asset_a), headers=admin_headers)
    # Even approving the authorization does not help an excluded asset.
    assert client.post(approve_url(authorization.id), headers=admin_headers).status_code == 201
    body = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert body["approved"] is False and body["reason"] == "asset_excluded"
    assert "Production database host" in body["detail"]
    db.refresh(asset_a)
    assert asset_a.is_in_scope is False


def test_exclusion_in_one_authorization_overrides_inclusion_in_another(client, db, project_a, authorization, asset_a, admin, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    client.post(approve_url(authorization.id), headers=admin_headers)
    assert client.get(status_url(asset_a.id), headers=admin_headers).json()["approved"] is True

    second = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(reference="ADDENDUM", status="draft")), admin
    )
    client.post(scope_url(second.id), json=exclude(asset_a, "Removed in addendum"), headers=admin_headers)
    body = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert body["approved"] is False and body["reason"] == "asset_excluded"
    assert body["authorization_reference"] == "ADDENDUM"
    db.refresh(asset_a)
    assert asset_a.is_in_scope is False
    with pytest.raises(ScanNotAuthorized):
        scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.WEB)


def test_expired_authorization_rejected_for_scanning(client, db, authorization, asset_a, admin, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    client.post(approve_url(authorization.id), headers=admin_headers)
    db.refresh(asset_a)
    assert asset_a.is_in_scope is True

    # Pure time check, no mutation.
    later = authorization.valid_until + timedelta(seconds=1)
    assert scope_service.evaluate_asset(db, asset_a, now=later).reason == "expired"
    earlier = authorization.valid_from - timedelta(seconds=1)
    assert scope_service.evaluate_asset(db, asset_a, now=earlier).reason == "not_yet_valid"

    # Simulate the clock passing valid_until without touching the service.
    authorization.valid_until = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    body = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert body["approved"] is False and body["reason"] == "expired"
    with pytest.raises(ScanNotAuthorized) as exc:
        scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.WEB)
    assert exc.value.reason == "expired"
    db.refresh(asset_a)
    assert asset_a.is_in_scope is False  # cached flag re-synced on read


def test_revoked_authorization_rejected_for_scanning(client, db, authorization, asset_a, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    client.post(approve_url(authorization.id), headers=admin_headers)
    client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "ended"}, headers=admin_headers)
    body = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert body["approved"] is False and body["reason"] == "revoked"
    with pytest.raises(ScanNotAuthorized) as exc:
        scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.NETWORK)
    assert exc.value.reason == "revoked"


def test_draft_authorization_rejected_for_scanning(client, db, project_a, asset_a, admin, admin_headers):
    draft = authorization_service.create_authorization(
        db, project_a.id, AuthorizationCreate(**authorization_body(status="draft")), admin
    )
    client.post(scope_url(draft.id), json=include(asset_a), headers=admin_headers)
    assert client.get(status_url(asset_a.id), headers=admin_headers).json()["reason"] == "not_active"


def test_unsupported_asset_type_for_module(client, db, authorization, asset_a, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    client.post(approve_url(authorization.id), headers=admin_headers)
    body = client.get(status_url(asset_a.id, "mobile"), headers=admin_headers).json()
    assert body["approved"] is False and body["reason"] == "asset_type_unsupported"
    with pytest.raises(ScanNotAuthorized):
        scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.MOBILE)
    assert scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.NETWORK).approved
    assert client.get(status_url(asset_a.id, "bogus"), headers=admin_headers).status_code == 422


def test_is_in_scope_not_writable_and_not_trusted(client, db, authorization, asset_a, admin_headers):
    r = client.patch(f"/api/v1/assets/{asset_a.id}", json={"is_in_scope": True}, headers=admin_headers)
    assert r.status_code == 422
    # A hand-set flag is never consulted for the decision.
    asset_a.is_in_scope = True
    db.commit()
    body = client.get(status_url(asset_a.id), headers=admin_headers).json()
    assert body["approved"] is False
    db.refresh(asset_a)
    assert asset_a.is_in_scope is False
    with pytest.raises(ScanNotAuthorized):
        scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.WEB)


def test_naive_now_rejected_by_evaluation(db, asset_a):
    with pytest.raises(ValueError):
        scope_service.evaluate_asset(db, asset_a, now=datetime(2026, 11, 2))


def test_authorization_apis_create_no_scan_jobs(client, db, authorization, asset_a, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    client.post(approve_url(authorization.id), headers=admin_headers)
    client.get(status_url(asset_a.id, "web"), headers=admin_headers)
    scope_service.validate_asset_for_scan(db, asset_a.id, ScanModule.WEB)
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_approval_history_survives_user_deactivation(client, db, authorization, asset_a, admin, admin_headers):
    client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers)
    approval = client.post(approve_url(authorization.id), headers=admin_headers).json()
    admin.is_active = False
    db.commit()
    row = db.get(ScopeApproval, uuid.UUID(approval["id"]))
    assert row.approved_by_name == admin.full_name and row.approved_by_email == admin.email
    assert db.get(type(authorization), authorization.id).status is AuthorizationStatus.ACTIVE


# Deletion must not erase authorization history (pre-commit hardening) ------
def test_asset_with_scope_entry_cannot_be_deleted(client, db, authorization, asset_a, admin_headers):
    entry = client.post(scope_url(authorization.id), json=include(asset_a), headers=admin_headers).json()
    client.post(approve_url(authorization.id), headers=admin_headers)
    r = client.delete(f"/api/v1/assets/{asset_a.id}", headers=admin_headers)
    assert r.status_code == 409 and "1 scope entry" in r.json()["detail"]
    assert db.get(type(asset_a), asset_a.id) is not None
    assert len(client.get(scope_url(authorization.id), headers=admin_headers).json()) == 1
    # Removing the entry (which invalidates the approval) makes deletion possible.
    assert client.delete(f"{scope_url(authorization.id)}/{entry['id']}", headers=admin_headers).status_code == 204
    history = client.get(f"{AUTHS}/{authorization.id}/approvals", headers=admin_headers).json()
    assert len(history) == 1 and history[0]["is_current"] is False  # snapshot preserved
    assert client.delete(f"/api/v1/assets/{asset_a.id}", headers=admin_headers).status_code == 204


def test_project_with_authorization_history_cannot_be_deleted(client, db, project_a, authorization, admin_headers):
    r = client.delete(f"/api/v1/projects/{project_a.id}", headers=admin_headers)
    assert r.status_code == 409 and "1 authorization record" in r.json()["detail"]
    assert client.get(f"{AUTHS}/{authorization.id}", headers=admin_headers).status_code == 200
    # Revoking keeps the record, so deletion is still refused: archive instead.
    client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "ended"}, headers=admin_headers)
    assert client.delete(f"/api/v1/projects/{project_a.id}", headers=admin_headers).status_code == 409
