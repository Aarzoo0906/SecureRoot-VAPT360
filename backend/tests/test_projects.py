import uuid

import pytest

from app.models.asset import Asset
from app.models.client import Client
from app.models.enums import AssetType, ProjectStatus
from app.models.project import Project
from tests.conftest import default_org_id

CLIENTS = "/api/v1/clients"
PROJECTS = "/api/v1/projects"

NEW_PROJECT = {
    "name": "Q4 Web Assessment",
    "description": "External web application test",
    "status": "active",
    "start_date": "2026-11-10",
    "end_date": "2026-11-28",
}

EXPECTED_KEYS = {
    "id", "client_id", "name", "code", "project_type", "priority", "description", "status", "start_date", "end_date",
    "created_by_id", "created_at", "updated_at",
    "my_access",        # D-03 (2026-12-07): effective project access; computed on GET /projects/{id} only
}


@pytest.fixture
def owner(db, admin) -> Client:
    c = Client(name="Owner Co", created_by_id=admin.id)
    db.add(c)
    db.commit()
    return c


@pytest.fixture
def other_client(db) -> Client:
    c = Client(name="Other Co", organization_id=default_org_id(db))
    db.add(c)
    db.commit()
    return c


@pytest.fixture
def project(db, owner, admin) -> Project:
    p = Project(client_id=owner.id, name="Existing project", created_by_id=admin.id)
    db.add(p)
    db.commit()
    return p


# 10. Admin creates under an existing client ---------------------------------
def test_admin_creates_project(client, owner, admin, admin_headers):
    response = client.post(f"{CLIENTS}/{owner.id}/projects", json=NEW_PROJECT, headers=admin_headers)
    assert response.status_code == 201, response.text
    body = response.json()
    assert set(body) == EXPECTED_KEYS
    assert body["my_access"] is None                      # not computed on create
    assert body["client_id"] == str(owner.id)
    assert body["status"] == "active"
    assert body["start_date"] == "2026-11-10"
    assert body["created_by_id"] == str(admin.id)


def test_create_defaults_status_to_planning(client, owner, admin_headers):
    response = client.post(f"{CLIENTS}/{owner.id}/projects", json={"name": "Minimal"}, headers=admin_headers)
    assert response.status_code == 201
    assert response.json()["status"] == ProjectStatus.PLANNING.value


def test_body_client_id_rejected(client, owner, other_client, admin_headers):
    """client_id must come from the URL; a body value is refused outright."""
    response = client.post(
        f"{CLIENTS}/{owner.id}/projects",
        json={**NEW_PROJECT, "client_id": str(other_client.id)},
        headers=admin_headers,
    )
    assert response.status_code == 422


def test_create_validates_dates_and_status(client, owner, admin_headers):
    bad_dates = {**NEW_PROJECT, "start_date": "2026-12-01", "end_date": "2026-11-01"}
    assert client.post(f"{CLIENTS}/{owner.id}/projects", json=bad_dates, headers=admin_headers).status_code == 422
    bad_status = {**NEW_PROJECT, "status": "finished"}
    assert client.post(f"{CLIENTS}/{owner.id}/projects", json=bad_status, headers=admin_headers).status_code == 422


# 11. Nonexistent client -----------------------------------------------------
def test_create_project_for_missing_client_404(client, admin_headers):
    response = client.post(f"{CLIENTS}/{uuid.uuid4()}/projects", json=NEW_PROJECT, headers=admin_headers)
    assert response.status_code == 404


# 12. Analyst cannot create ---------------------------------------------------
def test_analyst_cannot_create_project(client, owner, analyst_headers):
    response = client.post(f"{CLIENTS}/{owner.id}/projects", json=NEW_PROJECT, headers=analyst_headers)
    assert response.status_code == 403


# 13 / 14. Analyst lists and reads -------------------------------------------
def test_analyst_lists_and_reads_projects(client, db, owner, other_client, project, analyst, analyst_headers):
    # Day 28: without membership the project (and its client) are invisible: 404, never an empty 200.
    from sqlalchemy import delete
    from app.models.project_member import ProjectMember as _M
    db.execute(delete(_M).where(_M.user_id == analyst.id)); db.commit()  # drop the fixture membership
    assert client.get(f"{CLIENTS}/{owner.id}/projects", headers=analyst_headers).status_code == 404
    assert client.get(f"{PROJECTS}/{project.id}", headers=analyst_headers).status_code == 404
    from app.models.project_member import ProjectMember
    db.add(ProjectMember(project_id=project.id, user_id=analyst.id, role="analyst")); db.commit()

    listing = client.get(f"{CLIENTS}/{owner.id}/projects", headers=analyst_headers)
    assert listing.status_code == 200
    assert [p["id"] for p in listing.json()] == [str(project.id)]

    # A client with no visible project is not revealed.
    assert client.get(f"{CLIENTS}/{other_client.id}/projects", headers=analyst_headers).status_code == 404
    assert client.get(f"{CLIENTS}/{uuid.uuid4()}/projects", headers=analyst_headers).status_code == 404

    detail = client.get(f"{PROJECTS}/{project.id}", headers=analyst_headers)
    assert detail.status_code == 200
    assert detail.json()["client_id"] == str(owner.id)
    assert set(detail.json()) == EXPECTED_KEYS
    assert detail.json()["my_access"] == "write"          # analyst member, global analyst


# 15. Admin updates -----------------------------------------------------------
def test_admin_updates_project(client, project, admin_headers):
    response = client.patch(
        f"{PROJECTS}/{project.id}",
        json={"status": "completed", "end_date": "2026-11-30"},
        headers=admin_headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "completed"
    assert response.json()["end_date"] == "2026-11-30"
    assert response.json()["name"] == "Existing project"


def test_update_checks_dates_against_stored_values(client, db, project, admin_headers):
    project.start_date = __import__("datetime").date(2026, 11, 20)
    db.commit()
    response = client.patch(f"{PROJECTS}/{project.id}", json={"end_date": "2026-11-01"}, headers=admin_headers)
    assert response.status_code == 409


def test_update_cannot_move_project_between_clients(client, project, other_client, admin_headers):
    response = client.patch(
        f"{PROJECTS}/{project.id}", json={"client_id": str(other_client.id)}, headers=admin_headers
    )
    assert response.status_code == 422


# 16. Analyst cannot update ---------------------------------------------------
def test_analyst_cannot_update_project(client, project, analyst_headers):
    assert client.patch(f"{PROJECTS}/{project.id}", json={"status": "archived"}, headers=analyst_headers).status_code == 403


# 17. Missing project ---------------------------------------------------------
def test_missing_project_404(client, admin_headers):
    missing = uuid.uuid4()
    assert client.get(f"{PROJECTS}/{missing}", headers=admin_headers).status_code == 404
    assert client.patch(f"{PROJECTS}/{missing}", json={"name": "x"}, headers=admin_headers).status_code == 404
    assert client.delete(f"{PROJECTS}/{missing}", headers=admin_headers).status_code == 404
    assert client.get(f"{PROJECTS}/not-a-uuid", headers=admin_headers).status_code == 422


# Duplicate name within a client ---------------------------------------------
def test_duplicate_project_name_per_client(client, owner, other_client, project, admin_headers):
    dup = client.post(f"{CLIENTS}/{owner.id}/projects", json={"name": "existing PROJECT"}, headers=admin_headers)
    assert dup.status_code == 409
    # Same name under a different client is fine.
    ok = client.post(f"{CLIENTS}/{other_client.id}/projects", json={"name": "Existing project"}, headers=admin_headers)
    assert ok.status_code == 201


# 18. Safe deletion -----------------------------------------------------------
def test_delete_project_with_assets_rejected(client, db, project, admin_headers):
    db.add(Asset(project_id=project.id, name="Shop", asset_type=AssetType.WEB_APPLICATION, target="https://shop.example.com"))
    db.commit()

    response = client.delete(f"{PROJECTS}/{project.id}", headers=admin_headers)
    assert response.status_code == 409
    assert "archive" in response.json()["detail"]
    assert db.get(Project, project.id) is not None
    assert db.query(Asset).filter_by(project_id=project.id).count() == 1


def test_delete_empty_project(client, db, project, admin_headers):
    response = client.delete(f"{PROJECTS}/{project.id}", headers=admin_headers)
    assert response.status_code == 204
    assert db.get(Project, project.id) is None


def test_analyst_cannot_delete_project(client, project, analyst_headers):
    assert client.delete(f"{PROJECTS}/{project.id}", headers=analyst_headers).status_code == 403


# Cross-cutting ---------------------------------------------------------------
def test_unauthenticated_401(client, owner, project):
    assert client.get(f"{CLIENTS}/{owner.id}/projects").status_code == 401
    assert client.post(f"{CLIENTS}/{owner.id}/projects", json=NEW_PROJECT).status_code == 401
    assert client.get(f"{PROJECTS}/{project.id}").status_code == 401
    assert client.patch(f"{PROJECTS}/{project.id}", json={"name": "x"}).status_code == 401
    assert client.delete(f"{PROJECTS}/{project.id}").status_code == 401



# Project code, type and priority ---------------------------------------------
def _create(client, client_id, headers, **fields):
    body = {"name": f"P-{uuid.uuid4().hex[:6]}", **fields}
    return client.post(f"{CLIENTS}/{client_id}/projects", json=body, headers=headers)


def test_create_with_code_type_priority(client, db, owner, admin_headers):
    r = _create(client, owner.id, admin_headers, code="  nexa-vapt-001 ", project_type="web_application",
                priority="high", status="active")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["code"] == "NEXA-VAPT-001"                       # trimmed and upper-cased
    assert body["project_type"] == "web_application" and body["priority"] == "high" and body["status"] == "active"
    row = db.get(Project, uuid.UUID(body["id"]))
    assert row.code == "NEXA-VAPT-001" and row.priority.value == "high"
    fetched = client.get(f"{PROJECTS}/{body['id']}", headers=admin_headers).json()
    assert (fetched["code"], fetched["project_type"], fetched["priority"]) == ("NEXA-VAPT-001", "web_application", "high")


def test_new_fields_default_sensibly(client, owner, admin_headers):
    body = _create(client, owner.id, admin_headers).json()
    assert body["code"] is None and body["project_type"] is None
    assert body["priority"] == "medium" and body["status"] == "planning"


def test_existing_project_reads_as_medium_priority(client, project, admin_headers):
    body = client.get(f"{PROJECTS}/{project.id}", headers=admin_headers).json()
    assert body["priority"] == "medium" and body["code"] is None


def test_every_project_type_and_priority_is_accepted(client, owner, admin_headers):
    for t in ("web_application", "api", "network", "mobile_application", "infrastructure", "other"):
        assert _create(client, owner.id, admin_headers, project_type=t).status_code == 201, t
    # "cloud" was retired with the cloud categories (2026-11-23)
    assert _create(client, owner.id, admin_headers, project_type="cloud").status_code == 422
    for pr in ("low", "medium", "high", "critical"):
        assert _create(client, owner.id, admin_headers, priority=pr).status_code == 201, pr


def test_project_code_is_unique_across_clients_ignoring_case(client, owner, other_client, admin_headers):
    assert _create(client, owner.id, admin_headers, code="ACME-001").status_code == 201
    for cid, code in ((owner.id, "ACME-001"), (other_client.id, "acme-001")):
        r = _create(client, cid, admin_headers, code=code)
        assert r.status_code == 409 and r.json()["detail"] == "A project with this code already exists", r.text
    # Projects without a code never collide.
    assert _create(client, owner.id, admin_headers).status_code == 201
    assert _create(client, owner.id, admin_headers, code="").status_code == 201


def test_duplicate_name_message_is_unchanged(client, owner, admin_headers):
    assert _create(client, owner.id, admin_headers, name="Same").status_code == 201
    r = _create(client, owner.id, admin_headers, name="same", code="UNIQUE-1")
    assert r.status_code == 409 and "name" in r.json()["detail"]


@pytest.mark.parametrize("field, value", [
    ("code", "A"), ("code", "-ABC"), ("code", "ABC-"), ("code", "AB C"), ("code", "ABC/1"), ("code", "X" * 51),
    ("project_type", "pentest"), ("project_type", "Web Application"),
    ("priority", "urgent"), ("priority", None),
    ("status", "done"),
])
def test_create_rejects_invalid_values(client, owner, admin_headers, field, value):
    assert _create(client, owner.id, admin_headers, **{field: value}).status_code == 422, (field, value)


def test_update_code_type_priority_and_clear(client, owner, admin_headers):
    pid = _create(client, owner.id, admin_headers, code="UPD-1", project_type="api").json()["id"]
    url = f"{PROJECTS}/{pid}"
    body = client.patch(url, json={"code": "upd-2", "project_type": "infrastructure", "priority": "critical", "status": "on_hold"},
                        headers=admin_headers).json()
    assert (body["code"], body["project_type"], body["priority"], body["status"]) == ("UPD-2", "infrastructure", "critical", "on_hold")
    assert client.patch(url, json={"project_type": "cloud"}, headers=admin_headers).status_code == 422
    body = client.patch(url, json={"code": None, "project_type": None}, headers=admin_headers).json()
    assert body["code"] is None and body["project_type"] is None and body["priority"] == "critical"
    for field in ("priority", "status", "name"):
        assert client.patch(url, json={field: None}, headers=admin_headers).status_code == 422, field


def test_update_to_taken_code_conflicts_but_own_code_is_fine(client, owner, admin_headers):
    _create(client, owner.id, admin_headers, code="TAKEN-1")
    pid = _create(client, owner.id, admin_headers, code="MINE-1").json()["id"]
    r = client.patch(f"{PROJECTS}/{pid}", json={"code": "taken-1"}, headers=admin_headers)
    assert r.status_code == 409 and "code" in r.json()["detail"]
    assert client.patch(f"{PROJECTS}/{pid}", json={"code": "MINE-1", "priority": "low"}, headers=admin_headers).status_code == 200


def test_analyst_cannot_set_project_fields(client, project, owner, analyst_headers):
    assert _create(client, owner.id, analyst_headers, code="AN-1").status_code == 403
    assert client.patch(f"{PROJECTS}/{project.id}", json={"priority": "critical"}, headers=analyst_headers).status_code == 403
