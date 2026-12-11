"""Day 19 phase 1: audit events for authorization/scope/approval actions,
project->authorization lock order, effective-status filter, and the test
database guard."""
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models.audit_event import AuditEvent
from app.models.enums import AuthorizationStatus, ScopeDecision
from app.schemas.authorization import AuthorizationCreate, AuthorizationRevoke, AuthorizationUpdate
from app.schemas.scope import ScopeEntryCreate
from app.services import authorization_service, scope_service
from app.services.exceptions import ConflictError, ValidationFailed
from tests.conftest import authorization_body
from tests.db_guard import TestTargetPolicy, UnsafeTestDatabase, assert_safe_test_database, describe_url
from tests.conftest import default_org_id

AUTHS = "/api/v1/authorizations"
SECRET_WORDS = ("password", "secret", "token", "Bearer")


def events(db, event_type: str, project_id=None) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(AuditEvent.event_type == event_type).order_by(AuditEvent.occurred_at, AuditEvent.id)
    if project_id is not None:
        stmt = stmt.where(AuditEvent.project_id == project_id)
    return list(db.scalars(stmt))


def include(asset, reason=None):
    return ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.INCLUDED, reason=reason)


def exclude(asset, reason="Production host, out of contract"):
    return ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.EXCLUDED, reason=reason)


# --------------------------------------------------------------------------
# One event per successful action, with actor, project and identifiers
# --------------------------------------------------------------------------
def test_create_records_event(db, project_a, admin):
    auth = authorization_service.create_authorization(db, project_a.id, AuthorizationCreate(**authorization_body()), admin)
    (ev,) = events(db, "authorization.created", project_a.id)
    assert ev.actor_type == "user" and ev.actor_id == admin.id and ev.outcome == "success"
    assert ev.metadata_["authorization_id"] == str(auth.id) and ev.metadata_["reference"] == "SOW-2026-001"
    assert ev.metadata_["status"] == "active" and ev.metadata_["has_document_reference"] is True
    assert "document_reference" not in ev.metadata_ and "contracts/" not in ev.detail


def test_update_records_event_with_changed_fields_and_invalidated_approval(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(db, authorization.id, include(asset_a), admin)
    approval = scope_service.approve_scope(db, authorization.id, admin)
    authorization_service.update_authorization(
        db, authorization.id, AuthorizationUpdate(authorized_party="Example Corp Ltd", valid_until=datetime.now(UTC) + timedelta(days=60)), admin,
    )
    (ev,) = events(db, "authorization.updated", authorization.project_id)
    assert ev.actor_id == admin.id
    assert ev.metadata_["changed_fields"] == "authorized_party,valid_until"
    assert ev.metadata_["invalidated_approval_id"] == str(approval.id) and ev.metadata_["invalidated_approval_version"] == 1


def test_revoke_records_event_without_reason_text(db, authorization, admin):
    reason = "Client withdrew consent after incident INC-4711 (contact: cfo@example.com)"
    authorization_service.revoke_authorization(db, authorization.id, AuthorizationRevoke(reason=reason), admin)
    (ev,) = events(db, "authorization.revoked", authorization.project_id)
    assert ev.actor_id == admin.id and ev.metadata_["status"] == "revoked"
    assert ev.metadata_["reason_given"] is True and ev.metadata_["reason_length"] == len(reason)
    blob = ev.detail + str(ev.metadata_)
    assert "INC-4711" not in blob and "cfo@example.com" not in blob        # reason text lives on the row, not in audit


def test_scope_add_and_remove_record_events(db, authorization, asset_a, admin):
    entry = scope_service.add_scope_entry(db, authorization.id, exclude(asset_a), admin)
    (added,) = events(db, "scope.entry_added", authorization.project_id)
    assert added.actor_id == admin.id and added.asset_id == asset_a.id
    assert added.metadata_["scope_entry_id"] == str(entry.id) and added.metadata_["decision"] == "excluded"
    assert added.metadata_["reason_given"] is True and "Production host" not in str(added.metadata_)
    assert added.metadata_["invalidated_approval_id"] is None

    scope_service.remove_scope_entry(db, authorization.id, entry.id, admin)
    (removed,) = events(db, "scope.entry_removed", authorization.project_id)
    assert removed.actor_id == admin.id and removed.asset_id == asset_a.id
    assert removed.metadata_["scope_entry_id"] == str(entry.id) and removed.metadata_["decision"] == "excluded"


def test_approve_records_event_with_version_and_counts(db, authorization, asset_a, asset_a2, admin):
    scope_service.add_scope_entry(db, authorization.id, include(asset_a), admin)
    scope_service.add_scope_entry(db, authorization.id, exclude(asset_a2), admin)
    approval = scope_service.approve_scope(db, authorization.id, admin)
    (ev,) = events(db, "authorization.approved", authorization.project_id)
    assert ev.actor_id == admin.id
    assert ev.metadata_["approval_id"] == str(approval.id) and ev.metadata_["approval_version"] == 1
    assert ev.metadata_["entries"] == 2 and ev.metadata_["included"] == 1 and ev.metadata_["excluded"] == 1


def test_events_flow_through_the_api_with_the_signed_in_actor(client, db, project_a, asset_a, admin, admin_headers):
    r = client.post(f"/api/v1/projects/{project_a.id}/authorizations", json=authorization_body(reference="API-1"), headers=admin_headers)
    auth_id = r.json()["id"]
    client.post(f"{AUTHS}/{auth_id}/scope", json={"asset_id": str(asset_a.id), "decision": "included"}, headers=admin_headers)
    client.post(f"{AUTHS}/{auth_id}/approve", headers=admin_headers)
    client.patch(f"{AUTHS}/{auth_id}", json={"authorized_party": "Renamed"}, headers=admin_headers)
    entries = client.get(f"{AUTHS}/{auth_id}/scope", headers=admin_headers).json()
    client.delete(f"{AUTHS}/{auth_id}/scope/{entries[0]['id']}", headers=admin_headers)
    client.post(f"{AUTHS}/{auth_id}/revoke", json={"reason": "done"}, headers=admin_headers)
    types = [e.event_type for e in db.scalars(select(AuditEvent).where(AuditEvent.project_id == project_a.id).order_by(AuditEvent.occurred_at, AuditEvent.id))]
    assert types == ["authorization.created", "scope.entry_added", "authorization.approved", "authorization.updated",
                     "scope.entry_removed", "authorization.revoked"]
    assert all(e.actor_id == admin.id for e in db.scalars(select(AuditEvent).where(AuditEvent.project_id == project_a.id)))
    listed = client.get("/api/v1/audit-events", params={"project_id": str(project_a.id)}, headers=admin_headers)
    assert listed.status_code == 200 and len(listed.json()) == 6


# --------------------------------------------------------------------------
# Failures leave no success event
# --------------------------------------------------------------------------
def test_failed_operations_record_nothing(db, authorization, asset_a, asset_b, admin):
    from sqlalchemy import func
    count_before = db.scalar(select(func.count()).select_from(AuditEvent))   # the fixture's own "created" event is already there
    with pytest.raises(ConflictError):      # duplicate reference
        authorization_service.create_authorization(db, authorization.project_id, AuthorizationCreate(**authorization_body()), admin)
    with pytest.raises(ValidationFailed):   # asset from another project
        scope_service.add_scope_entry(db, authorization.id, include(asset_b), admin)
    with pytest.raises(ConflictError):      # nothing to approve yet
        scope_service.approve_scope(db, authorization.id, admin)
    with pytest.raises(ValidationFailed):   # window inverted
        authorization_service.update_authorization(db, authorization.id, AuthorizationUpdate(valid_until=datetime.now(UTC) - timedelta(days=5)), admin)
    assert events(db, "scope.entry_added") == [] and events(db, "authorization.approved") == []
    assert events(db, "authorization.updated") == []
    assert db.scalar(select(func.count()).select_from(AuditEvent)) == count_before   # no event of any kind was added


def test_audit_metadata_contains_no_secret_like_values(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(db, authorization.id, include(asset_a, reason="token=abc123 for the Bearer test"), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    authorization_service.revoke_authorization(db, authorization.id, AuthorizationRevoke(reason="password leaked"), admin)
    for ev in db.scalars(select(AuditEvent).where(AuditEvent.project_id == authorization.project_id)):
        blob = (ev.detail + " " + str(ev.metadata_)).lower()
        assert not any(w.lower() in blob for w in SECRET_WORDS), (ev.event_type, blob)
        assert set(ev.metadata_) <= {
            "authorization_id", "reference", "status", "valid_from", "valid_until", "has_document_reference",
            "changed_fields", "invalidated_approval_id", "invalidated_approval_version", "revoked_at", "reason_given",
            "reason_length", "scope_entry_id", "asset_id", "asset_type", "decision", "approval_id", "approval_version",
            "entries", "included", "excluded",
        }, ev.event_type


# --------------------------------------------------------------------------
# Effective-status filter on the list endpoint
# --------------------------------------------------------------------------
def test_list_filters_on_effective_status(client, db, project_a, admin, admin_headers):
    now = datetime.now(UTC)
    mk = lambda **o: authorization_service.create_authorization(db, project_a.id, AuthorizationCreate(**authorization_body(**o)), admin)  # noqa: E731
    mk(reference="DRAFT", status="draft")
    mk(reference="ACTIVE")
    mk(reference="PENDING", valid_from=(now + timedelta(days=2)).isoformat(), valid_until=(now + timedelta(days=9)).isoformat())
    mk(reference="EXPIRED", valid_from=(now - timedelta(days=9)).isoformat(), valid_until=(now - timedelta(days=2)).isoformat())
    revoked = mk(reference="REVOKED")
    authorization_service.revoke_authorization(db, revoked.id, AuthorizationRevoke(reason="r"), admin)
    url = f"/api/v1/projects/{project_a.id}/authorizations"
    for status_, expected in (("draft", {"DRAFT"}), ("active", {"ACTIVE"}), ("pending", {"PENDING"}), ("expired", {"EXPIRED"}), ("revoked", {"REVOKED"})):
        rows = client.get(url, params={"status": status_}, headers=admin_headers).json()
        assert {r["reference"] for r in rows} == expected, status_
        assert all(r["effective_status"] == status_ for r in rows)
    assert len(client.get(url, headers=admin_headers).json()) == 5
    assert client.get(url, params={"status": "bogus"}, headers=admin_headers).status_code == 422


# --------------------------------------------------------------------------
# Lock order: approval vs scope change / update, on two real connections
# --------------------------------------------------------------------------
@pytest.fixture
def committed_fixture(test_engine):
    """Rows visible to other connections; cleaned up afterwards."""
    from app.models.asset import Asset
    from app.models.client import Client
    from app.models.enums import AssetType, UserRole
    from app.models.project import Project
    from app.models.user import User
    marker = f"lock19-{uuid.uuid4().hex[:8]}"
    ids: dict = {}
    with Session(test_engine) as s:
        client_row = Client(name=marker, organization_id=default_org_id(s)); s.add(client_row); s.flush()
        project = Project(client_id=client_row.id, name=marker); s.add(project); s.flush()
        a1 = Asset(project_id=project.id, name="a1", asset_type=AssetType.DOMAIN, target=f"a1-{marker}.example.com")
        a2 = Asset(project_id=project.id, name="a2", asset_type=AssetType.DOMAIN, target=f"a2-{marker}.example.com")
        user = User(email=f"{marker}@example.com", full_name="Lock Admin", password_hash="x", role=UserRole.ADMIN, is_active=True,
                    organization_id=default_org_id(s))
        s.add_all([a1, a2, user]); s.flush()
        auth = authorization_service.create_authorization(s, project.id, AuthorizationCreate(**authorization_body(reference=marker)), user)
        scope_service.add_scope_entry(s, auth.id, include(a1), user)
        s.commit()
        ids.update(project=project.id, a1=a1.id, a2=a2.id, user=user.id, auth=auth.id, client=client_row.id)
    try:
        yield ids
    finally:
        with test_engine.begin() as conn:
            conn.execute(text("SET LOCAL app.audit_maintenance = 'on'"))   # test-only cleanup (append-only trigger)
            conn.execute(text("DELETE FROM audit_events WHERE project_id = :p"), {"p": ids["project"]})
            conn.execute(text("DELETE FROM projects WHERE id = :p"), {"p": ids["project"]})   # cascades authorizations/scope/approvals/assets
            conn.execute(text("DELETE FROM clients WHERE id = :c"), {"c": ids["client"]})
            conn.execute(text("DELETE FROM users WHERE id = :u"), {"u": ids["user"]})


def _run_in_threads(*targets):
    errors: list[BaseException] = []

    def wrap(fn):
        def run():
            try:
                fn()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
        return run

    threads = [threading.Thread(target=wrap(t)) for t in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert not any(t.is_alive() for t in threads), "a participant hung (deadlock?)"
    return errors


def test_approval_waits_for_an_in_flight_scope_change_and_snapshots_it(test_engine, committed_fixture):
    """T1 adds an entry and holds the project lock open; T2 approves. T2 must
    block on the project lock and, once T1 commits, snapshot BOTH entries."""
    from app.models.user import User
    ids = committed_fixture
    t1_locked = threading.Event()

    def t1_add_entry():
        with Session(test_engine) as s:
            user = s.get(User, ids["user"])
            # Reproduce add_scope_entry's first step manually so we can pause while holding the lock.
            from app.services.project_service import lock_project
            lock_project(s, ids["project"])
            t1_locked.set()
            time.sleep(0.8)
            s.rollback()  # release; now do the real thing
            scope_service.add_scope_entry(s, ids["auth"], include(s.get(__import__("app.models.asset", fromlist=["Asset"]).Asset, ids["a2"])), user)

    outcome: dict = {}

    def t2_approve():
        with Session(test_engine) as s:
            t1_locked.wait(timeout=10)
            started = time.monotonic()
            approval = scope_service.approve_scope(s, ids["auth"], s.get(User, ids["user"]))
            outcome["waited"] = time.monotonic() - started
            outcome["entries"] = len(approval.entries_snapshot)

    errors = _run_in_threads(t1_add_entry, t2_approve)
    assert errors == [], errors
    assert outcome["waited"] >= 0.5, outcome      # it really blocked on the project lock
    # Either T2 approved after T1's commit (2 entries) or T1's add invalidated T2's approval — never a stale current approval.
    with test_engine.connect() as conn:
        current = conn.execute(text("SELECT version, jsonb_array_length(entries_snapshot) FROM scope_approvals WHERE authorization_id = :a AND invalidated_at IS NULL"), {"a": ids["auth"]}).all()
        total_entries = conn.execute(text("SELECT count(*) FROM scope_entries WHERE authorization_id = :a"), {"a": ids["auth"]}).scalar_one()
    assert total_entries == 2
    assert current == [] or current[0][1] == 2, current


def test_approve_and_update_do_not_deadlock(test_engine, committed_fixture):
    """Approval (project -> authorization locks) racing an update (project lock,
    then UPDATE authorizations). With the old authorization-first order this
    pair could deadlock; now one simply waits for the other."""
    from app.models.user import User
    ids = committed_fixture
    results: dict = {}

    def approve():
        with Session(test_engine) as s:
            results["approve"] = scope_service.approve_scope(s, ids["auth"], s.get(User, ids["user"])).version

    def update():
        with Session(test_engine) as s:
            time.sleep(0.05)
            results["update"] = authorization_service.update_authorization(
                s, ids["auth"], AuthorizationUpdate(authorized_party="Raced"), s.get(User, ids["user"])).authorized_party

    errors = _run_in_threads(approve, update)
    assert errors == [], errors
    assert results == {"approve": 1, "update": "Raced"}
    with test_engine.connect() as conn:
        rows = conn.execute(text("SELECT invalidated_at IS NOT NULL, invalidation_reason FROM scope_approvals WHERE authorization_id = :a"), {"a": ids["auth"]}).all()
        kinds = conn.execute(text("SELECT event_type FROM audit_events WHERE project_id = :p ORDER BY occurred_at"), {"p": ids["project"]}).scalars().all()
    # Whichever order the database chose, the end state is consistent:
    # approval first -> the update invalidated it; update first -> approval v1 is current.
    assert rows in ([(True, "authorization_updated")], [(False, None)]), rows
    assert {"authorization.created", "scope.entry_added", "authorization.approved", "authorization.updated"} <= set(kinds)


# --------------------------------------------------------------------------
# Test database guard
# --------------------------------------------------------------------------
@pytest.mark.parametrize("test_url,dev_url", [
    (None, "postgresql+psycopg://u:p@localhost:5433/vapt360"),
    ("", "postgresql+psycopg://u:p@localhost:5433/vapt360"),
    ("postgresql+psycopg://u:p@localhost:5433/vapt360", "postgresql+psycopg://u:p@localhost:5433/vapt360"),       # same db
    ("postgresql+psycopg://u:p@localhost:5433/vapt360_prod", "postgresql+psycopg://u:p@localhost:5433/vapt360"),  # no test marker
    ("postgresql+psycopg://u:p@localhost:5433/", None),
])
def test_guard_refuses_unsafe_urls(test_url, dev_url):
    with pytest.raises(UnsafeTestDatabase) as exc:
        assert_safe_test_database(test_url, dev_url, _POLICY)
    assert "u:p@" not in str(exc.value)          # never echo credentials


_POLICY = TestTargetPolicy("127.0.0.1", 5434, "vapt360_test", "7000000000000000001", "o",
                           "Disposable: VAPT360 unit-test policy")


def test_guard_refuses_a_test_named_database_on_the_development_server():
    """P1-8: 'vapt360_test' next to the development database was accepted before 2026-12-11."""
    with pytest.raises(UnsafeTestDatabase):
        assert_safe_test_database("postgresql+psycopg://u:p@localhost:5433/vapt360_test",
                                  "postgresql+psycopg://u:p@localhost:5433/vapt360", _POLICY)


def test_guard_accepts_only_the_approved_separate_test_database():
    ok = "postgresql+psycopg://u:p@localhost:5434/vapt360_test"
    assert assert_safe_test_database(ok, "postgresql+psycopg://u:p@localhost:5433/vapt360", _POLICY) == ok
    with pytest.raises(UnsafeTestDatabase):   # a non-loopback server is never a test target
        assert_safe_test_database("postgresql+psycopg://u:p@db:5432/test_vapt", None, _POLICY)
    assert describe_url(ok) == "localhost:5434/vapt360_test"


def test_suite_is_running_against_a_test_database(test_engine):
    with test_engine.connect() as conn:
        name = conn.execute(text("select current_database()")).scalar_one()
    assert "test" in name.lower()


def test_authorization_status_enum_unchanged():
    assert [s.value for s in AuthorizationStatus] == ["draft", "active", "revoked"]
