import uuid

import pytest

from app.models.client import Client
from app.models.project import Project

CLIENTS = "/api/v1/clients"

NEW_CLIENT = {
    "name": "Acme Retail",
    "industry": "Retail",
    "contact_name": "Jo Buyer",
    "contact_email": "jo@acme.example.com",
    "notes": "Annual VAPT engagement",
}

EXPECTED_KEYS = {
    "id", "name", "industry", "contact_name", "contact_email", "notes",
    "website", "phone", "country", "city", "description", "status",
    "created_by_id", "created_at", "updated_at",
}


@pytest.fixture
def existing_client(db, admin) -> Client:
    client = Client(name="Existing Co", industry="Finance", created_by_id=admin.id)
    db.add(client)
    db.commit()
    return client


# 1. Admin creates ------------------------------------------------------------
def test_admin_creates_client(client, admin, admin_headers):
    response = client.post(CLIENTS, json=NEW_CLIENT, headers=admin_headers)
    assert response.status_code == 201, response.text
    body = response.json()
    assert set(body) == EXPECTED_KEYS
    assert body["name"] == "Acme Retail"
    assert body["created_by_id"] == str(admin.id)
    uuid.UUID(body["id"])  # serialises as a valid UUID string


def test_create_rejects_unknown_and_internal_fields(client, admin_headers):
    for extra in ({"id": str(uuid.uuid4())}, {"created_by_id": str(uuid.uuid4())}, {"bogus": 1}):
        response = client.post(CLIENTS, json={**NEW_CLIENT, **extra}, headers=admin_headers)
        assert response.status_code == 422, extra


def test_create_validates_fields(client, admin_headers):
    assert client.post(CLIENTS, json={**NEW_CLIENT, "name": "   "}, headers=admin_headers).status_code == 422
    assert client.post(CLIENTS, json={**NEW_CLIENT, "contact_email": "nope"}, headers=admin_headers).status_code == 422
    assert client.post(CLIENTS, json={}, headers=admin_headers).status_code == 422


# 2. Analyst cannot create ----------------------------------------------------
def test_analyst_cannot_create_client(client, analyst_headers):
    response = client.post(CLIENTS, json=NEW_CLIENT, headers=analyst_headers)
    assert response.status_code == 403


# 3 / 4. Analyst can list and retrieve ---------------------------------------
def test_analyst_lists_and_reads_clients(client, db, existing_client, analyst, analyst_headers):
    # Day 28: an analyst sees a client only through a project they belong to.
    assert client.get(CLIENTS, headers=analyst_headers).json() == []
    assert client.get(f"{CLIENTS}/{existing_client.id}", headers=analyst_headers).status_code == 404
    from app.models.project import Project
    from app.models.project_member import ProjectMember
    project = Project(client_id=existing_client.id, name="Member project")
    db.add(project); db.commit()
    db.add(ProjectMember(project_id=project.id, user_id=analyst.id, role="analyst")); db.commit()

    listing = client.get(CLIENTS, headers=analyst_headers)
    assert listing.status_code == 200
    assert [c["id"] for c in listing.json()] == [str(existing_client.id)]

    detail = client.get(f"{CLIENTS}/{existing_client.id}", headers=analyst_headers)
    assert detail.status_code == 200
    assert detail.json()["name"] == "Existing Co"
    assert set(detail.json()) == EXPECTED_KEYS


def test_list_pagination_params_validated(client, analyst_headers):
    assert client.get(f"{CLIENTS}?limit=0", headers=analyst_headers).status_code == 422
    assert client.get(f"{CLIENTS}?limit=500", headers=analyst_headers).status_code == 422
    assert client.get(f"{CLIENTS}?limit=1&offset=0", headers=analyst_headers).status_code == 200


# 5. Admin updates ------------------------------------------------------------
def test_admin_updates_client(client, existing_client, admin_headers):
    response = client.patch(
        f"{CLIENTS}/{existing_client.id}",
        json={"industry": "Banking", "notes": None},
        headers=admin_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["industry"] == "Banking"
    assert body["notes"] is None
    assert body["name"] == "Existing Co"  # untouched


def test_update_requires_a_field(client, existing_client, admin_headers):
    assert client.patch(f"{CLIENTS}/{existing_client.id}", json={}, headers=admin_headers).status_code == 422


# 6. Analyst cannot update ----------------------------------------------------
def test_analyst_cannot_update_client(client, existing_client, analyst_headers):
    response = client.patch(
        f"{CLIENTS}/{existing_client.id}", json={"industry": "X"}, headers=analyst_headers
    )
    assert response.status_code == 403


# 7. Missing client -----------------------------------------------------------
def test_missing_client_404(client, admin_headers):
    missing = uuid.uuid4()
    assert client.get(f"{CLIENTS}/{missing}", headers=admin_headers).status_code == 404
    assert client.patch(f"{CLIENTS}/{missing}", json={"name": "x"}, headers=admin_headers).status_code == 404
    assert client.delete(f"{CLIENTS}/{missing}", headers=admin_headers).status_code == 404


def test_invalid_uuid_422(client, admin_headers):
    assert client.get(f"{CLIENTS}/not-a-uuid", headers=admin_headers).status_code == 422


# 8. Duplicate ----------------------------------------------------------------
def test_duplicate_client_name_conflict(client, existing_client, admin_headers):
    response = client.post(CLIENTS, json={"name": "existing co"}, headers=admin_headers)
    assert response.status_code == 409

    other = client.post(CLIENTS, json={"name": "Other Co"}, headers=admin_headers).json()
    rename = client.patch(
        f"{CLIENTS}/{other['id']}", json={"name": "Existing Co"}, headers=admin_headers
    )
    assert rename.status_code == 409


# 9. Delete with projects is rejected ----------------------------------------
def test_delete_client_with_projects_rejected(client, db, existing_client, admin_headers):
    db.add(Project(client_id=existing_client.id, name="Live project"))
    db.commit()

    response = client.delete(f"{CLIENTS}/{existing_client.id}", headers=admin_headers)
    assert response.status_code == 409
    assert "project" in response.json()["detail"]
    assert db.get(Client, existing_client.id) is not None
    assert db.query(Project).filter_by(client_id=existing_client.id).count() == 1


def test_delete_empty_client(client, db, existing_client, admin_headers):
    response = client.delete(f"{CLIENTS}/{existing_client.id}", headers=admin_headers)
    assert response.status_code == 204
    assert response.content == b""
    assert db.get(Client, existing_client.id) is None


def test_analyst_cannot_delete_client(client, existing_client, analyst_headers):
    assert client.delete(f"{CLIENTS}/{existing_client.id}", headers=analyst_headers).status_code == 403


# Cross-cutting ---------------------------------------------------------------
def test_unauthenticated_401(client, existing_client):
    assert client.get(CLIENTS).status_code == 401
    assert client.post(CLIENTS, json=NEW_CLIENT).status_code == 401
    assert client.get(f"{CLIENTS}/{existing_client.id}").status_code == 401
    assert client.delete(f"{CLIENTS}/{existing_client.id}").status_code == 401


def test_no_user_data_leaks(client, existing_client, admin_headers):
    response = client.get(f"{CLIENTS}/{existing_client.id}", headers=admin_headers)
    text = response.text
    assert "password" not in text and "email@" not in text and "admin@example.com" not in text


# Client profile fields (website, phone, country, city, description, status) --
PROFILE = {
    "website": "https://acme.example.com",
    "phone": "+91 (11) 4000-1234",
    "country": "India",
    "city": "  New Delhi  ",
    "description": "Retail chain with 40 stores.",
    "status": "prospect",
}


def test_create_with_profile_fields_round_trips(client, db, admin_headers):
    response = client.post(CLIENTS, json={**NEW_CLIENT, **PROFILE}, headers=admin_headers)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["website"] == "https://acme.example.com"
    assert body["phone"] == "+91 (11) 4000-1234"
    assert body["country"] == "India" and body["city"] == "New Delhi"   # trimmed
    assert body["description"] == "Retail chain with 40 stores."
    assert body["status"] == "prospect"
    fetched = client.get(f"{CLIENTS}/{body['id']}", headers=admin_headers).json()
    assert {k: fetched[k] for k in PROFILE} == {**PROFILE, "city": "New Delhi"}
    row = db.get(Client, uuid.UUID(body["id"]))
    assert row.status.value == "prospect" and row.city == "New Delhi"


def test_status_defaults_to_active_and_profile_fields_to_null(client, admin_headers):
    body = client.post(CLIENTS, json={"name": "Minimal Co"}, headers=admin_headers).json()
    assert body["status"] == "active"
    assert all(body[k] is None for k in ("website", "phone", "country", "city", "description"))


def test_existing_row_without_status_reads_as_active(client, existing_client, admin_headers):
    assert client.get(f"{CLIENTS}/{existing_client.id}", headers=admin_headers).json()["status"] == "active"


@pytest.mark.parametrize("field, value", [
    ("website", "acme.example.com"),            # no scheme
    ("website", "ftp://acme.example.com"),
    ("website", "javascript:alert(1)"),
    ("website", "https://user:pw@acme.example.com"),
    ("website", "https://acme example.com"),
    ("website", "https://" + "a" * 250 + ".com"),
    ("phone", "call me"),
    ("phone", "1234"),                          # fewer than 5 digits
    ("phone", "+1 555 0100 ext 9"),
    ("phone", "1" * 33),
    ("country", "x" * 101),
    ("city", "x" * 101),
    ("description", "x" * 5_001),
    ("status", "archived"),
    ("status", None),
])
def test_create_rejects_invalid_profile_values(client, admin_headers, field, value):
    response = client.post(CLIENTS, json={**NEW_CLIENT, field: value}, headers=admin_headers)
    assert response.status_code == 422, (field, value, response.text)


def test_update_profile_fields_and_clear(client, existing_client, admin_headers):
    url = f"{CLIENTS}/{existing_client.id}"
    body = client.patch(url, json={**PROFILE, "status": "inactive"}, headers=admin_headers).json()
    assert body["status"] == "inactive" and body["website"] == PROFILE["website"]
    body = client.patch(url, json={"website": None, "phone": "", "city": None}, headers=admin_headers).json()
    assert body["website"] is None and body["phone"] is None and body["city"] is None
    assert body["country"] == "India" and body["status"] == "inactive"      # untouched
    assert body["industry"] == "Finance"


def test_update_cannot_clear_status_or_set_unknown_value(client, existing_client, admin_headers):
    url = f"{CLIENTS}/{existing_client.id}"
    assert client.patch(url, json={"status": None}, headers=admin_headers).status_code == 422
    assert client.patch(url, json={"status": "deleted"}, headers=admin_headers).status_code == 422
    assert client.patch(url, json={"website": "not a url"}, headers=admin_headers).status_code == 422
    assert client.get(url, headers=admin_headers).json()["status"] == "active"


def test_analyst_cannot_change_status(client, existing_client, analyst_headers):
    response = client.patch(f"{CLIENTS}/{existing_client.id}", json={"status": "inactive"}, headers=analyst_headers)
    assert response.status_code == 403
