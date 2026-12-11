"""SBOM API (checkpoint 3B): routes, auth, RBAC, upload validation, duplicates,
downloads and reads. Database-free: run with --noconftest.

The real FastAPI routes, role guards, upload streaming, executor and import
pipeline run; only the session-backed repository and the project-access
adapter are replaced by in-memory doubles (tests/sbom_api_support.py).
"""
from __future__ import annotations

import json
import uuid

import pytest
from fastapi import APIRouter, FastAPI

from app.core import rate_limit
from app.core.config import get_settings
from app.main import app as real_app
from app.models.enums import UserRole
from app.modules import mount_enabled_modules
from app.services.access_service import Need
from tests.sbom_api_support import FakeAccess, InMemorySbomRepository, World, build_client, make_user
from tests.sbom_parser_support import as_json, cyclonedx, fixture_bytes

API = "/api/v1/sbom/documents"
SECRET = "TOPSECRET-SBOM-MARKER-5f2c"


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    rate_limit.limiter.reset()


@pytest.fixture
def world():
    return World()


@pytest.fixture
def env(world):
    """Org A: admin, analyst (member, analyst role), viewer (member); project A with an asset; project B (other org)."""
    project = world.project(world.org_a)
    other_project_same_org = world.project(world.org_a)
    foreign = world.project(world.org_b)
    users = {
        "admin": make_user(UserRole.ADMIN, world.org_a),
        "analyst": make_user(UserRole.ANALYST, world.org_a),
        "viewer": make_user(UserRole.VIEWER, world.org_a),
        "outsider": make_user(UserRole.ANALYST, world.org_a),        # same org, no membership
        "foreign_admin": make_user(UserRole.ADMIN, world.org_b),
        "super_admin": make_user(UserRole.SUPER_ADMIN, world.org_a),
    }
    world.join(project, users["analyst"], "analyst")
    world.join(project, users["viewer"], "viewer")
    return {"world": world, "repo": InMemorySbomRepository(), "access": FakeAccess(world), "project": project,
            "asset": world.asset(project), "other_asset": world.asset(other_project_same_org),
            "foreign": foreign, "foreign_asset": world.asset(foreign), **users}


def client(env, who="analyst"):
    return build_client(env["repo"], env["access"], env[who] if who else None)


def upload(env, content: bytes, who="analyst", *, project=None, headers=None, **params):
    query = {"project_id": str((project or env["project"]).id), **{k: str(v) for k, v in params.items() if v is not None}}
    return client(env, who).post(API, params=query, content=content, headers=headers or {})


# ---------------------------------------------------------------- A. routes, flag, auth, RBAC

def test_routes_are_absent_when_the_module_is_disabled():
    assert not [p for p in real_app.openapi()["paths"] if "/sbom" in p]
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": False}))
    assert router.routes == []


def test_routes_are_mounted_when_enabled():
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": True}))
    app.include_router(router)
    paths = {p: sorted(ops) for p, ops in app.openapi()["paths"].items()}
    inventory = "/api/v1/sbom/components"          # checkpoint 5A: read-only project inventory
    assert paths == {"/api/v1/modules": ["get"], API: ["get", "post"], f"{API}/{{document_id}}": ["get"],
                     f"{API}/{{document_id}}/download": ["get"], f"{API}/{{document_id}}/components": ["get"],
                     f"{API}/{{document_id}}/dependencies": ["get"], inventory: ["get"],
                     f"{inventory}/{{identity_key}}": ["get"], f"{inventory}/{{identity_key}}/relationships": ["get"]}


@pytest.mark.parametrize("method,path", [("post", API), ("get", API), ("get", f"{API}/{uuid.uuid4()}"),
                                         ("get", f"{API}/{uuid.uuid4()}/download"), ("get", f"{API}/{uuid.uuid4()}/components"),
                                         ("get", f"{API}/{uuid.uuid4()}/dependencies")])
def test_every_route_requires_authentication(env, method, path):
    c = client(env, None)
    for headers in ({}, {"Authorization": "Bearer not-a-token"}):
        r = c.request(method.upper(), path, params={"project_id": str(env["project"].id)}, content=b"{}", headers=headers)
        assert r.status_code == 401, (method, path, r.status_code)
    assert env["repo"].documents == {}


def test_upload_needs_an_analyst_or_admin_with_project_write(env):
    doc = fixture_bytes("cyclonedx-1.4.json")
    assert upload(env, doc, "viewer").status_code == 403            # role guard
    assert upload(env, doc, "super_admin").status_code == 403       # platform operator: no tenant data
    assert upload(env, doc, "outsider").status_code == 404          # not a member: invisible
    assert upload(env, doc, "foreign_admin").status_code == 404     # other organisation
    assert env["repo"].documents == {} and env["repo"].audits == []
    assert upload(env, doc, "analyst").status_code == 201
    assert (env["project"].id, Need.WRITE) in env["access"].calls


def test_viewers_read_but_super_admins_do_not(env):
    upload(env, fixture_bytes("cyclonedx-1.4.json"), "admin")
    assert client(env, "viewer").get(API, params={"project_id": str(env["project"].id)}).status_code == 200
    assert client(env, "super_admin").get(API, params={"project_id": str(env["project"].id)}).status_code == 403


# ---------------------------------------------------------------- B. upload validation

def test_project_is_required_and_validated(env):
    c = client(env)
    assert c.post(API, content=b"{}").status_code == 422                                  # missing project_id
    assert c.post(API, params={"project_id": "not-a-uuid"}, content=b"{}").status_code == 422
    assert c.post(API, params={"project_id": str(uuid.uuid4())}, content=b"{}").status_code == 404
    r = upload(env, fixture_bytes("cyclonedx-1.4.json"), "analyst", project=env["foreign"])
    assert r.status_code == 404 and r.json()["detail"] == "Project not found"             # same body as a missing project


@pytest.mark.parametrize("asset_key", ["other_asset", "foreign_asset", None])
def test_asset_must_belong_to_the_project(env, asset_key):
    asset_id = env[asset_key].id if asset_key else uuid.uuid4()
    r = upload(env, fixture_bytes("cyclonedx-1.4.json"), asset_id=asset_id)
    assert r.status_code == 404 and r.json()["detail"] == "Asset not found"
    assert env["repo"].documents == {}


def test_asset_of_the_project_is_recorded(env):
    r = upload(env, fixture_bytes("cyclonedx-1.4.json"), asset_id=env["asset"].id)
    assert r.status_code == 201 and r.json()["asset_id"] == str(env["asset"].id)


def test_forged_organisation_parameters_are_ignored(env):
    r = upload(env, fixture_bytes("cyclonedx-1.4.json"), organization_id=env["world"].org_b, org_id=env["world"].org_b)
    assert r.status_code == 201
    stored = next(iter(env["repo"].documents.values()))
    assert stored.project_id == env["project"].id        # the organisation follows the project, from the auth context


def test_oversized_upload_is_refused_while_streaming(env, monkeypatch):
    settings = get_settings().model_copy(update={"sbom_upload_max_bytes": 2048})
    monkeypatch.setattr("app.modules.sbom.routes.get_settings", lambda: settings)
    big = as_json(cyclonedx(padding="x" * 5000))
    r = upload(env, big)
    assert r.status_code == 413
    # A lying Content-Length cannot get past the cap either.
    r = client(env).post(API, params={"project_id": str(env["project"].id)}, content=big, headers={"Content-Length": "100"})
    assert r.status_code in (400, 413)
    assert env["repo"].documents == {} and env["repo"].audits == []


def test_an_upload_without_content_length_is_refused_with_411(env):
    """RW-13 (2026-12-09): a chunked body has no Content-Length; it is refused before anything is read or stored."""
    body = fixture_bytes("cyclonedx-1.4.json")

    def chunked():
        yield body

    r = client(env).post(API, params={"project_id": str(env["project"].id)}, content=chunked())
    assert r.status_code == 411 and "Content-Length" in r.json()["detail"]
    assert env["repo"].documents == {} and env["repo"].audits == []
    r = upload(env, body, headers={"Content-Length": "not-a-number"})
    assert r.status_code in (400, 411)                     # a non-numeric length is never trusted
    assert env["repo"].documents == {}


def test_upload_limit_setting_is_bounded():
    from app.core.config import Settings
    field = Settings.model_fields["sbom_upload_max_bytes"]
    assert field.default == 20 * 1024 * 1024
    assert any(getattr(m, "le", None) == 50 * 1024 * 1024 for m in field.metadata)


@pytest.mark.parametrize("file_name,content_type", [
    ("report.pdf", "application/pdf"), ("../../etc/passwd", "text/plain"), (None, None),
    ("bom.xml", "application/json"), ("C:\\Windows\\evil<script>.json", "image/png"),
])
def test_format_detection_ignores_name_and_content_type(env, file_name, content_type):
    params = {"file_name": file_name} if file_name else {}
    headers = {"Content-Type": content_type} if content_type else {}
    r = client(env).post(API, params={"project_id": str(env["project"].id), **params},
                         content=fixture_bytes("spdx-2.3.json"), headers=headers)
    assert r.status_code == 201
    body = r.json()
    assert (body["original_format"], body["serialization"]) == ("spdx", "json")
    assert "/" not in body["file_name"] and "\\" not in body["file_name"] and "<" not in body["file_name"]


def test_multipart_bodies_are_refused_with_guidance(env):
    r = client(env).post(API, params={"project_id": str(env["project"].id)}, content=b"--x\r\n",
                         headers={"Content-Type": "multipart/form-data; boundary=x"})
    assert r.status_code == 415


@pytest.mark.parametrize("content,validation_status,code", [
    (b"hello world", "not_validated", "unrecognised_format"),
    (as_json(cyclonedx(specVersion="1.7")), "not_validated", "unsupported_version"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "1.6",', "invalid", "malformed_json"),
    (b"", "invalid", "empty_document"),
])
def test_unsupported_and_malformed_documents_are_recorded_as_failed_imports(env, content, validation_status, code):
    r = upload(env, content)
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert detail["import_status"] == "failed" and detail["validation_status"] == validation_status
    assert detail["errors"][0]["code"] == code
    stored = env["repo"].documents[uuid.UUID(detail["document_id"])]
    assert stored.content is None and stored.component_count == 0
    assert env["repo"].children_of(stored.id) == ([], [])
    assert env["repo"].audit_types() == ["sbom.import_failed"]


# ---------------------------------------------------------------- C. parser integration

@pytest.mark.parametrize("name,fmt,serialization,version,components,dependencies,status", [
    ("cyclonedx-1.6.json", "cyclonedx", "json", "1.6", 6, 6, "valid_with_warnings"),
    ("cyclonedx-1.6.xml", "cyclonedx", "xml", "1.6", 6, 6, "valid_with_warnings"),
    ("spdx-2.3.json", "spdx", "json", "2.3", 4, 7, "valid_with_warnings"),
    ("spdx-2.3.spdx", "spdx", "tag_value", "2.3", 4, 7, "valid_with_warnings"),
    ("cyclonedx-1.4.json", "cyclonedx", "json", "1.4", 2, 1, "valid"),
    ("spdx-2.2.json", "spdx", "json", "2.2", 2, 2, "valid"),
])
def test_supported_formats_are_imported(env, name, fmt, serialization, version, components, dependencies, status):
    r = upload(env, fixture_bytes(name), file_name=name)
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["original_format"], body["serialization"], body["specification_version"]) == (fmt, serialization, version)
    assert (body["component_count"], body["dependency_count"]) == (components, dependencies)
    assert body["import_status"] == "completed" and body["validation_status"] == status
    assert "content" not in body
    stored_components, stored_dependencies = env["repo"].children_of(uuid.UUID(body["id"]))
    assert (len(stored_components), len(stored_dependencies)) == (components, dependencies)
    assert env["repo"].audit_types() == ["sbom.imported"]


def test_warnings_and_unresolved_references_are_kept(env):
    body = upload(env, fixture_bytes("spdx-2.3.json")).json()
    assert body["validation_status"] == "valid_with_warnings"
    assert any(w["code"] == "unresolved_reference" for w in body["validation_warnings"])
    _, deps = env["repo"].children_of(uuid.UUID(body["id"]))
    unknown = [d for d in deps if d["dependency_metadata"].get("target_kind") == "unknown"]
    assert len(unknown) == 1 and unknown[0]["target_component_id"] is None
    assert unknown[0]["resolution_status"] == "unresolved_target"


# ---------------------------------------------------------------- D. duplicates

def test_same_document_twice_in_one_project_is_a_conflict(env):
    doc = fixture_bytes("cyclonedx-1.6.json")
    first = upload(env, doc)
    second = upload(env, doc)
    assert first.status_code == 201 and second.status_code == 409
    assert second.json()["detail"]["existing_document_id"] == first.json()["id"]
    assert len(env["repo"].documents) == 1
    assert env["repo"].audit_types() == ["sbom.imported", "sbom.import_duplicate"]


def test_same_document_in_another_project_is_not_a_duplicate(env):
    second_project = env["world"].project(env["world"].org_a)
    doc = fixture_bytes("cyclonedx-1.6.json")
    assert upload(env, doc, "admin").status_code == 201
    assert upload(env, doc, "admin", project=second_project).status_code == 201


def test_archived_and_failed_documents_do_not_block_a_reimport(env):
    doc = fixture_bytes("cyclonedx-1.4.json")
    first = upload(env, doc).json()
    env["repo"].documents[uuid.UUID(first["id"])].archived_at = __import__("datetime").datetime.now()
    assert upload(env, doc).status_code == 201                         # archived: re-import allowed
    bad = b'{"bomFormat": "CycloneDX", "specVersion": "1.6",'
    assert upload(env, bad).status_code == 422
    assert upload(env, bad).status_code == 422                         # failed attempts never block


def test_a_concurrent_duplicate_that_wins_the_race_is_caught_by_the_unique_index(env):
    repo = env["repo"]
    doc = fixture_bytes("cyclonedx-1.6.json")
    import hashlib
    sha = hashlib.sha256(doc).hexdigest()
    repo.before_add_document = lambda _d: (repo.commit_concurrent_document(env["project"].id, sha), setattr(repo, "before_add_document", None))
    r = upload(env, doc)
    assert r.status_code == 409 and "existing_document_id" not in r.json()["detail"]
    assert len(repo.documents) == 1                                     # only the concurrent one
    assert repo.components == [] and repo.dependencies == []            # nothing partial from the loser
    assert repo.audit_types() == ["sbom.import_duplicate"]


# ---------------------------------------------------------------- F. download

def test_viewer_downloads_the_original_bytes_with_safe_headers(env):
    original = fixture_bytes("spdx-2.3.spdx")
    doc_id = upload(env, original, file_name='../weird "name";.spdx').json()["id"]
    r = client(env, "viewer").get(f"{API}/{doc_id}/download")
    assert r.status_code == 200 and r.content == original
    assert r.headers["content-type"].startswith("text/spdx")
    disposition = r.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="') and disposition.count('"') == 2 and ";" not in disposition[22:]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"
    assert env["repo"].audit_types()[-1] == "sbom.downloaded"


@pytest.mark.parametrize("name,media", [("cyclonedx-1.6.json", "application/vnd.cyclonedx+json"),
                                        ("cyclonedx-1.6.xml", "application/vnd.cyclonedx+xml"),
                                        ("spdx-2.3.json", "application/spdx+json")])
def test_download_media_type_follows_the_detected_format(env, name, media):
    doc_id = upload(env, fixture_bytes(name)).json()["id"]
    assert client(env).get(f"{API}/{doc_id}/download").headers["content-type"].startswith(media)


def test_download_is_refused_outside_the_project_and_for_failed_imports(env):
    doc_id = upload(env, fixture_bytes("cyclonedx-1.4.json")).json()["id"]
    for who in ("outsider", "foreign_admin"):
        r = client(env, who).get(f"{API}/{doc_id}/download")
        assert r.status_code == 404 and r.json()["detail"] == "SBOM document not found"
    assert client(env, "super_admin").get(f"{API}/{doc_id}/download").status_code == 403
    failed_id = upload(env, b"not an sbom").json()["detail"]["document_id"]
    assert client(env).get(f"{API}/{failed_id}/download").status_code == 404
    assert client(env).get(f"{API}/{uuid.uuid4()}/download").status_code == 404
    assert "sbom.downloaded" not in env["repo"].audit_types()


# ---------------------------------------------------------------- reads

def test_document_list_filters_paginates_and_never_includes_content(env):
    for name in ("cyclonedx-1.4.json", "spdx-2.2.json", "cyclonedx-1.5.xml"):
        upload(env, fixture_bytes(name), asset_id=env["asset"].id if name.endswith(".xml") else None)
    upload(env, b"garbage")
    c = client(env, "viewer")
    base = {"project_id": str(env["project"].id)}
    page = c.get(API, params={**base, "limit": 2}).json()
    assert page["total"] == 4 and len(page["items"]) == 2 and page["limit"] == 2
    rest = c.get(API, params={**base, "limit": 2, "offset": 2}).json()
    assert {i["id"] for i in page["items"]}.isdisjoint(i["id"] for i in rest["items"])
    assert c.get(API, params={**base, "import_status": "failed"}).json()["total"] == 1
    assert c.get(API, params={**base, "asset_id": str(env["asset"].id)}).json()["total"] == 1
    assert c.get(API, params={**base, "asset_id": str(env["other_asset"].id)}).status_code == 404
    assert all("content" not in item and "provenance" not in item for item in page["items"])
    assert c.get(API, params={**base, "limit": 1000}).status_code == 422


def test_document_detail_shows_metadata_not_content(env):
    doc_id = upload(env, fixture_bytes("cyclonedx-1.6.json")).json()["id"]
    detail = client(env, "viewer").get(f"{API}/{doc_id}").json()
    assert detail["document_serial_number"] == "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"
    assert detail["provenance"]["primary_component_reference"] == "acme-portal"
    assert "content" not in detail
    assert client(env, "foreign_admin").get(f"{API}/{doc_id}").status_code == 404


def test_components_in_source_order_with_pagination(env):
    doc_id = upload(env, fixture_bytes("cyclonedx-1.6.json")).json()["id"]
    c = client(env, "viewer")
    first = c.get(f"{API}/{doc_id}/components", params={"limit": 4}).json()
    second = c.get(f"{API}/{doc_id}/components", params={"limit": 4, "offset": 4}).json()
    assert first["total"] == 6 and [i["ordinal"] for i in first["items"] + second["items"]] == list(range(6))
    assert first["items"][0]["name"] == "acme-portal" and first["items"][0]["component_metadata"]["primary"] is True
    zlib = next(i for i in second["items"] if i["name"] == "zlib")
    assert zlib["source_reference"] is None                          # no invented reference
    assert client(env, "outsider").get(f"{API}/{doc_id}/components").status_code == 404


def test_dependencies_keep_unresolved_references_and_stable_order(env):
    doc_id = upload(env, fixture_bytes("spdx-2.3.json")).json()["id"]
    c = client(env, "viewer")
    page = c.get(f"{API}/{doc_id}/dependencies").json()
    keys = [(d["source_reference"], d["relationship_type"], d["target_reference"]) for d in page["items"]]
    assert page["total"] == 7 and keys == sorted(keys)
    assert c.get(f"{API}/{doc_id}/dependencies").json() == page                         # stable
    statuses = {d["target_reference"]: d["resolution_status"] for d in page["items"]}
    assert statuses["NONE"] == "unresolved_target" and statuses["SPDXRef-Package-commons-lang3"] == "unresolved_target"
    describes = next(d for d in page["items"] if d["relationship_type"] == "describes")
    assert describes["resolution_status"] == "unresolved_source" and describes["source_component_id"] is None
    only_resolved = c.get(f"{API}/{doc_id}/dependencies", params={"resolution_status": "resolved"}).json()
    assert {d["resolution_status"] for d in only_resolved["items"]} == {"resolved"}
    assert client(env, "foreign_admin").get(f"{API}/{doc_id}/dependencies").status_code == 404


# ---------------------------------------------------------------- G. security

def test_cross_tenant_document_ids_look_missing(env):
    foreign_repo_doc = upload(env, fixture_bytes("cyclonedx-1.4.json"), "foreign_admin", project=env["foreign"]).json()
    for path in ("", "/download", "/components", "/dependencies"):
        r = client(env, "admin").get(f"{API}/{foreign_repo_doc['id']}{path}")
        assert r.status_code == 404 and r.json()["detail"] == "SBOM document not found", path


def test_failed_import_errors_never_echo_document_content(env):
    hostile = as_json(cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": SECRET * 2000}], dependencies=[]))
    r = upload(env, hostile)
    assert r.status_code == 422 and SECRET not in r.text
    audit_text = json.dumps(env["repo"].audits, default=str)
    assert SECRET not in audit_text


def test_parser_crash_becomes_a_failed_import_without_details(env, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError(f"internal failure with {SECRET}")
    monkeypatch.setattr("app.modules.sbom.service.parse_sbom", boom)
    r = upload(env, fixture_bytes("cyclonedx-1.4.json"))
    assert r.status_code == 422 and r.json()["detail"]["errors"] == [{"code": "parser_error", "message": "the document could not be processed"}]
    assert SECRET not in r.text and SECRET not in json.dumps(env["repo"].audits, default=str)


def test_xml_attack_payload_is_refused_and_recorded(env):
    xxe = (b'<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b'<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><metadata><timestamp>&x;</timestamp></metadata></bom>')
    r = upload(env, xxe)
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["code"] == "forbidden_xml_declaration"


def test_rate_limit_applies_to_uploads(env, monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: True)
    rate_limit.limiter.reset()
    codes = [upload(env, as_json(cyclonedx(version=i + 1))).status_code for i in range(11)]
    assert codes[:10] == [201] * 10 and codes[10] == 429


def test_busy_import_capacity_returns_503(env, monkeypatch):
    from app.modules.sbom import execution
    monkeypatch.setattr("app.modules.sbom.routes.executor", execution.BoundedExecutor(concurrency=1, max_waiting=0))
    from app.modules.sbom import routes
    routes.executor._admitted = 1                                    # one import already running
    r = upload(env, fixture_bytes("cyclonedx-1.4.json"))
    assert r.status_code == 503 and r.headers["retry-after"] == "30"
    assert env["repo"].documents == {}
