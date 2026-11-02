import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from app.models.enums import AuthorizationStatus
from app.models.scan_job import ScanJob
from app.models.scope import ScopeApproval
from app.services import scope_service
from app.schemas.scope import ScopeEntryCreate
from app.models.enums import ScopeDecision
from tests.conftest import authorization_body

AUTHS = "/api/v1/authorizations"


def project_auths(project_id) -> str:
    return f"/api/v1/projects/{project_id}/authorizations"


EXPECTED_KEYS = {
    "id", "project_id", "reference", "authorized_party", "authorized_by_name", "valid_from",
    "valid_until", "document_reference", "status", "effective_status", "created_by_id",
    "revoked_at", "revoked_by_id", "revoke_reason", "current_approval_id",
    "current_approval_version", "created_at", "updated_at",
}


def _approve(db, authorization, asset, admin):
    scope_service.add_scope_entry(
        db, authorization.id, ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.INCLUDED), admin
    )
    return scope_service.approve_scope(db, authorization.id, admin)


# 1. Admin creates ------------------------------------------------------------
def test_admin_creates_authorization(client, project_a, admin, admin_headers):
    r = client.post(project_auths(project_a.id), json=authorization_body(), headers=admin_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert set(body) == EXPECTED_KEYS
    assert body["project_id"] == str(project_a.id)
    assert body["created_by_id"] == str(admin.id)
    assert body["status"] == "active"
    assert body["effective_status"] == "active"
    assert body["current_approval_id"] is None
    assert body["revoked_at"] is None


def test_default_status_is_draft(client, project_a, admin_headers):
    body = authorization_body()
    del body["status"]
    r = client.post(project_auths(project_a.id), json=body, headers=admin_headers)
    assert r.status_code == 201
    assert r.json()["status"] == "draft" and r.json()["effective_status"] == "draft"


# 2. Analyst cannot create ----------------------------------------------------
def test_analyst_cannot_create(client, project_a, analyst_headers):
    r = client.post(project_auths(project_a.id), json=authorization_body(), headers=analyst_headers)
    assert r.status_code == 403


def test_unauthenticated_rejected(client, project_a):
    assert client.post(project_auths(project_a.id), json=authorization_body()).status_code == 401
    assert client.get(project_auths(project_a.id)).status_code == 401


# 3. Analyst can list and read -----------------------------------------------
def test_analyst_can_list_and_read(client, project_a, authorization, analyst_headers):
    r = client.get(project_auths(project_a.id), headers=analyst_headers)
    assert r.status_code == 200
    assert [a["id"] for a in r.json()] == [str(authorization.id)]
    r = client.get(f"{AUTHS}/{authorization.id}", headers=analyst_headers)
    assert r.status_code == 200 and r.json()["reference"] == "SOW-2026-001"


# 4. Invalid date range -------------------------------------------------------
def test_invalid_date_range_rejected(client, project_a, admin_headers):
    now = datetime.now(UTC)
    body = authorization_body(valid_from=now.isoformat(), valid_until=(now - timedelta(days=1)).isoformat())
    r = client.post(project_auths(project_a.id), json=body, headers=admin_headers)
    assert r.status_code == 422


def test_naive_datetimes_rejected(client, project_a, admin_headers):
    body = authorization_body(valid_from="2026-11-01T00:00:00", valid_until="2026-12-01T00:00:00")
    r = client.post(project_auths(project_a.id), json=body, headers=admin_headers)
    assert r.status_code == 422


def test_partial_update_window_checked_against_stored(client, authorization, admin_headers):
    before = (authorization.valid_from - timedelta(days=5)).isoformat()
    r = client.patch(f"{AUTHS}/{authorization.id}", json={"valid_until": before}, headers=admin_headers)
    assert r.status_code == 422


# Timezone handling -----------------------------------------------------------
def test_offset_datetimes_normalised_to_utc(client, project_a, admin_headers):
    body = authorization_body(
        valid_from="2026-11-01T09:30:00+05:30", valid_until="2026-12-01T09:30:00+05:30"
    )
    r = client.post(project_auths(project_a.id), json=body, headers=admin_headers)
    assert r.status_code == 201, r.text
    stored = datetime.fromisoformat(r.json()["valid_from"])
    assert stored == datetime(2026, 11, 1, 4, 0, tzinfo=UTC)


def test_effective_status_is_derived(client, project_a, admin_headers):
    now = datetime.now(UTC)
    past = authorization_body(
        reference="PAST", valid_from=(now - timedelta(days=10)).isoformat(),
        valid_until=(now - timedelta(days=1)).isoformat(),
    )
    future = authorization_body(
        reference="FUTURE", valid_from=(now + timedelta(days=1)).isoformat(),
        valid_until=(now + timedelta(days=10)).isoformat(),
    )
    r1 = client.post(project_auths(project_a.id), json=past, headers=admin_headers)
    r2 = client.post(project_auths(project_a.id), json=future, headers=admin_headers)
    assert r1.json()["status"] == "active" and r1.json()["effective_status"] == "expired"
    assert r2.json()["status"] == "active" and r2.json()["effective_status"] == "pending"


# 7. Missing project ------------------------------------------------------------
def test_missing_project_returns_404(client, admin_headers):
    missing = uuid.uuid4()
    assert client.post(project_auths(missing), json=authorization_body(), headers=admin_headers).status_code == 404
    assert client.get(project_auths(missing), headers=admin_headers).status_code == 404
    assert client.get(f"{AUTHS}/{missing}", headers=admin_headers).status_code == 404


# Duplicates ----------------------------------------------------------------------
def test_duplicate_reference_in_project_rejected(client, project_a, project_b, authorization, admin_headers):
    r = client.post(project_auths(project_a.id), json=authorization_body(reference="sow-2026-001"), headers=admin_headers)
    assert r.status_code == 409
    # Same reference is fine in another project.
    r = client.post(project_auths(project_b.id), json=authorization_body(), headers=admin_headers)
    assert r.status_code == 201


# 8. Cannot move across projects -------------------------------------------------
def test_authorization_cannot_be_moved(client, authorization, project_b, admin_headers):
    r = client.patch(f"{AUTHS}/{authorization.id}", json={"project_id": str(project_b.id)}, headers=admin_headers)
    assert r.status_code == 422
    r = client.post(project_auths(project_b.id), json=authorization_body(project_id=str(project_b.id)), headers=admin_headers)
    assert r.status_code == 422


def test_approver_fields_not_accepted(client, project_a, admin_headers):
    for extra in ({"created_by_id": str(uuid.uuid4())}, {"revoked_at": datetime.now(UTC).isoformat()}):
        r = client.post(project_auths(project_a.id), json=authorization_body(**extra), headers=admin_headers)
        assert r.status_code == 422


# 9. Updating invalidates approval ------------------------------------------------
def test_update_invalidates_approval(client, db, authorization, asset_a, admin, admin_headers):
    approval = _approve(db, authorization, asset_a, admin)
    assert client.get(f"{AUTHS}/{authorization.id}", headers=admin_headers).json()["current_approval_id"] == str(approval.id)

    r = client.patch(
        f"{AUTHS}/{authorization.id}",
        json={"valid_until": (datetime.now(UTC) + timedelta(days=60)).isoformat()},
        headers=admin_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["current_approval_id"] is None
    db.refresh(approval)
    assert approval.invalidated_at is not None
    assert approval.invalidation_reason == "authorization_updated"
    # Cached flag follows the derived state.
    db.refresh(asset_a)
    assert asset_a.is_in_scope is False
    # History is preserved, never overwritten.
    history = client.get(f"{AUTHS}/{authorization.id}/approvals", headers=admin_headers).json()
    assert len(history) == 1 and history[0]["is_current"] is False


# Revocation ----------------------------------------------------------------------
def test_admin_revokes_authorization(client, db, authorization, asset_a, admin, admin_headers):
    _approve(db, authorization, asset_a, admin)
    r = client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "Client withdrew consent"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "revoked" and body["effective_status"] == "revoked"
    assert body["revoked_by_id"] == str(admin.id)
    assert body["revoke_reason"] == "Client withdrew consent"
    assert body["current_approval_id"] is None
    db.refresh(asset_a)
    assert asset_a.is_in_scope is False
    # Terminal state.
    assert client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "again"}, headers=admin_headers).status_code == 409
    assert client.patch(f"{AUTHS}/{authorization.id}", json={"status": "active"}, headers=admin_headers).status_code == 409


def test_analyst_cannot_revoke_or_update(client, authorization, analyst_headers):
    assert client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "x"}, headers=analyst_headers).status_code == 403
    assert client.patch(f"{AUTHS}/{authorization.id}", json={"status": "draft"}, headers=analyst_headers).status_code == 403


def test_revoked_status_not_settable_via_patch(client, authorization, admin_headers):
    r = client.patch(f"{AUTHS}/{authorization.id}", json={"status": "revoked"}, headers=admin_headers)
    assert r.status_code == 422
    assert client.patch(f"{AUTHS}/{authorization.id}", json={}, headers=admin_headers).status_code == 422


def test_revoke_requires_reason(client, authorization, admin_headers):
    assert client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "  "}, headers=admin_headers).status_code == 422
    assert client.post(f"{AUTHS}/{authorization.id}/revoke", json={}, headers=admin_headers).status_code == 422


# Missing or inactive users -----------------------------------------------------
def test_inactive_admin_cannot_act(client, db, authorization, admin, admin_headers):
    admin.is_active = False
    db.commit()
    r = client.patch(f"{AUTHS}/{authorization.id}", json={"status": "draft"}, headers=admin_headers)
    assert r.status_code == 401


# 25. No scan jobs are created ---------------------------------------------------
def test_no_scan_jobs_created(client, db, project_a, authorization, asset_a, admin, admin_headers):
    _approve(db, authorization, asset_a, admin)
    client.patch(f"{AUTHS}/{authorization.id}", json={"authorized_party": "Example Corp Ltd"}, headers=admin_headers)
    client.post(f"{AUTHS}/{authorization.id}/revoke", json={"reason": "done"}, headers=admin_headers)
    assert db.scalar(select(func.count()).select_from(ScanJob)) == 0
    assert db.scalar(select(func.count()).select_from(ScopeApproval)) == 1
    assert db.get(type(authorization), authorization.id).status is AuthorizationStatus.REVOKED
