import uuid

import pytest

from app.models.asset import Asset
from app.models.client import Client
from app.models.enums import AssetType, ProjectStatus
from app.models.project import Project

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
    "id", "client_id", "name", "description", "status", "start_date", "end_date",
    "created_by_id", "created_at", "updated_at",
}


@pytest.fixture
def owner(db, admin) -> Client:
    c = Client(name="Owner Co", created_by_id=admin.id)
    db.add(c)
    db.commit()
    return c


@pytest.fixture
def other_client(db) -> Client:
    c = Client(name="Other Co")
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
def test_analyst_lists_and_reads_projects(client, owner, other_client, project, analyst_headers):
    listing = client.get(f"{CLIENTS}/{owner.id}/projects", headers=analyst_headers)
    assert listing.status_code == 200
    assert [p["id"] for p in listing.json()] == [str(project.id)]

    empty = client.get(f"{CLIENTS}/{other_client.id}/projects", headers=analyst_headers)
    assert empty.status_code == 200 and empty.json() == []

    assert client.get(f"{CLIENTS}/{uuid.uuid4()}/projects", headers=analyst_headers).status_code == 404

    detail = client.get(f"{PROJECTS}/{project.id}", headers=analyst_headers)
    assert detail.status_code == 200
    assert detail.json()["client_id"] == str(owner.id)
    assert set(detail.json()) == EXPECTED_KEYS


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
