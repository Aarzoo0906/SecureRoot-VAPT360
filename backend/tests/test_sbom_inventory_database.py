"""Project-wide SBOM inventory against real PostgreSQL (checkpoint 5B).

Database-backed: like every such test this file goes through tests/conftest.py,
which migrates TEST_DATABASE_URL to head. Run it ONLY against an approved
disposable database (TEST_DATABASE_URL pointed at a vapt360_test_* scratch
database for that process only), never against vapt360_test before the SBOM
migration is approved for it.

What the database-free tests (test_sbom_inventory_api.py) cannot prove and
these do:

* the compiled statements run on PostgreSQL and return the intended
  aggregation (array_agg(...)[1], count(DISTINCT), bool_or HAVING, the
  lateral jsonb_array_elements, the purl regular expression);
* documents imported through the real ingestion pipeline (CycloneDX JSON and
  XML, SPDX tag-value) group as specified;
* row-level security hides other tenants from the inventory SQL even when
  project authorisation is bypassed, and the application role needs no new
  privilege;
* concurrent imports are never partly visible to inventory reads;
* one inventory response reads one snapshot even while imports commit
  concurrently: the list's total always matches its page, and the detail's
  occurrence total matches its page and the entry (5B remediation; the
  former strict xfail passed on PostgreSQL and was removed).

Sections A-F use conftest's rolled-back `db` session (table owner: RLS
bypassed, so they test the SQL and the routes' authorisation); G-H switch to
vapt360_app explicitly; I uses committed data through independent
application-role sessions and cleans up after itself.
"""
from __future__ import annotations

import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.api.routes import auth as auth_routes
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.project_member import ProjectMember
from app.models.sbom import SbomDocument
from app.models.user import User
from app.modules import mount_enabled_modules
from app.modules.sbom import service
from app.modules.sbom.repository import PURL_VERSION_PATTERN, SqlAlchemySbomRepository, purl_without_version
from app.modules.sbom.validation.limits import DEFAULT_LIMITS
from app.services import auth_service
from tests.conftest import STRONG_PASSWORD, _login
from tests.sbom_parser_support import as_json, cdx_xml, cyclonedx, tag_value
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole
from tests.test_sbom_postgres_gaps import (  # noqa: F401  (fixtures)
    WAIT, _audit_rows, _http_app, _owner_mode, _sha, _tenant_session, as_application_role, committed_tenant,
)

API = "/api/v1/sbom/components"
DOCS = "/api/v1/sbom/documents"
T0 = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
LODASH = "pkg:npm/lodash@4.17.21"


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch):
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    rate_limit.limiter.reset()


# ---------------------------------------------------------------- builders

def comp(ref: str, name: str, version: str | None = None, *, purl: str | None = None, group: str | None = None,
         ctype: str = "library", licenses: list[str] | None = None, hashes: list[str] | None = None, cpe: str | None = None) -> dict:
    c: dict = {"type": ctype, "bom-ref": ref, "name": name}
    for key, value in (("version", version), ("purl", purl), ("group", group), ("cpe", cpe)):
        if value is not None:
            c[key] = value
    if licenses:
        c["licenses"] = [{"expression": x} if " " in x else {"license": {"id": x}} for x in licenses]
    if hashes:
        c["hashes"] = [{"alg": "SHA-256", "content": h} for h in hashes]
    return c


def cdx(*components: dict, deps: list[dict] | None = None) -> bytes:
    return as_json(cyclonedx(serialNumber=f"urn:uuid:{uuid.uuid4()}", components=list(components), dependencies=deps or []))


def lodash_xml(version: str = "4.17.21") -> bytes:
    return cdx_xml(f'<components><component type="library" bom-ref="lodash-x"><name>lodash</name><version>{version}</version>'
                   f'<purl>pkg:npm/lodash@{version}</purl></component></components>', attributes=f'version="1" serialNumber="urn:uuid:{uuid.uuid4()}"')


def lodash_tag_value(version: str = "4.17.21") -> bytes:
    return tag_value(f"\nPackageName: lodash\nSPDXID: SPDXRef-lodash\nPackageVersion: {version}\n"
                     f"PackageDownloadLocation: NOASSERTION\nExternalRef: PACKAGE-MANAGER purl pkg:npm/lodash@{version}\n",
                     header=f"SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\nDocumentName: tv\n"
                            f"DocumentNamespace: https://example.org/spdx/{uuid.uuid4()}\nCreator: Tool: example-1.0\n"
                            f"Created: 2024-05-01T10:00:00Z\n")


# ---------------------------------------------------------------- fixtures

@pytest.fixture
def inv(db):
    """The real auth routes and SBOM module on conftest's rolled-back session."""
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    router.include_router(auth_routes.router)
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": True}))
    app.include_router(router)

    def _override_get_db():
        yield db

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as c:
        yield c


@pytest.fixture
def people(db, inv, admin, analyst, viewer, super_admin, project_a, project_b, asset_a, asset_a2):
    outsider = auth_service.register_user(db, organization_id=admin.organization_id, email="outsider@example.com",
                                          full_name="Out Sider", password=STRONG_PASSWORD, role=UserRole.ANALYST)
    db.add(ProjectMember(project_id=project_b.id, user_id=outsider.id, role="analyst", origin="manual"))
    db.commit()
    headers = {name: _login(inv, user.email) for name, user in
               (("admin", admin), ("analyst", analyst), ("viewer", viewer), ("super_admin", super_admin), ("outsider", outsider))}
    return headers


def imported(c: TestClient, headers, project, content: bytes, **params) -> uuid.UUID:
    r = c.post(DOCS, params={"project_id": str(project.id), **{k: str(v) for k, v in params.items()}}, content=content, headers=headers)
    assert r.status_code == 201, r.text
    return uuid.UUID(r.json()["id"])


def at(db, doc_id: uuid.UUID, minutes: int) -> None:
    db.execute(update(SbomDocument).where(SbomDocument.id == doc_id).values(imported_at=T0 + timedelta(minutes=minutes)))
    db.commit()


def archive(db, doc_id: uuid.UUID) -> None:
    db.execute(update(SbomDocument).where(SbomDocument.id == doc_id).values(archived_at=T0))     # test setup: no archive API
    db.commit()


def listing(c, headers, project, **params) -> dict:
    r = c.get(API, params={"project_id": str(project.id), "limit": "200", **{k: str(v) for k, v in params.items()}}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def by_key(body: dict) -> dict[str, dict]:
    return {i["identity_key"]: i for i in body["items"]}


def key_of(c, headers, project, purl: str) -> str:
    matches = [i for i in listing(c, headers, project)["items"] if i["purl"] == purl]
    assert len(matches) == 1, (purl, matches)
    return matches[0]["identity_key"]


# ---------------------------------------------------------------- A. grouping

def test_same_version_in_three_formats_is_one_entry(db, inv, people, project_a, asset_a):
    a = imported(inv, people["admin"], project_a, cdx(comp("l", "lodash", "4.17.21", purl=LODASH)), asset_id=asset_a.id)
    b = imported(inv, people["admin"], project_a, lodash_xml())
    c = imported(inv, people["admin"], project_a, lodash_tag_value())
    body = listing(inv, people["viewer"], project_a)
    assert body["total"] == 1
    entry = body["items"][0]
    assert (entry["purl"], entry["document_count"], entry["occurrence_count"]) == (LODASH, 3, 3)
    detail = inv.get(f"{API}/{entry['identity_key']}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    formats = sorted((o["original_format"], o["serialization"]) for o in detail["occurrences"]["items"])
    assert formats == [("cyclonedx", "json"), ("cyclonedx", "xml"), ("spdx", "tag_value")]
    assert {o["sbom_document_id"] for o in detail["occurrences"]["items"]} == {str(a), str(b), str(c)}


def test_versions_and_lookalike_packages_stay_separate(db, inv, people, project_a):
    imported(inv, people["admin"], project_a, cdx(
        comp("l1", "lodash", "4.17.21", purl=LODASH), comp("l2", "lodash", "4.17.20", purl="pkg:npm/lodash@4.17.20"),
        comp("l3", "lodash", "4.17.19", purl="pkg:npm/lodash@4.17.19"), comp("p", "lodash", "4.17.21", purl="pkg:pypi/lodash@4.17.21"),
        comp("s", "lodash", "4.17.21", purl="pkg:npm/%40scope/lodash@4.17.21"),
        comp("ng", "core", "17.0.1", purl="pkg:npm/@angular/core@17.0.1"), comp("ng2", "core", "17.0.0", purl="pkg:npm/@angular/core@17.0.0")))
    items = listing(inv, people["viewer"], project_a)["items"]
    assert sorted(i["purl"] for i in items) == sorted([LODASH, "pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.19",
                                                       "pkg:pypi/lodash@4.17.21", "pkg:npm/%40scope/lodash@4.17.21",
                                                       "pkg:npm/@angular/core@17.0.1", "pkg:npm/@angular/core@17.0.0"])
    assert all(i["document_count"] == 1 for i in items)


def test_components_without_purl_group_by_type_group_name_and_version(db, inv, people, project_a):
    imported(inv, people["admin"], project_a, cdx(comp("a", "internal-lib", "2.0"), comp("b", "internal-lib", "2.0", group="team-b")))
    imported(inv, people["admin"], project_a, cdx(comp("x", "internal-lib", "2.0"), comp("y", "internal-lib", "2.0", ctype="framework"),
                                                  comp("z", "internal-lib", "3.0")))
    items = listing(inv, people["viewer"], project_a)["items"]
    shape = sorted((i["group_name"] or "", i["component_type"], i["version"], i["document_count"]) for i in items)
    assert shape == [("", "framework", "2.0", 1), ("", "library", "2.0", 2), ("", "library", "3.0", 1), ("team-b", "library", "2.0", 1)]


def test_archived_failed_and_other_projects_and_tenants_do_not_contribute(db, inv, people, project_a, project_b, tenant_b):
    imported(inv, people["admin"], project_a, cdx(comp("k", "kept", "1.0")))
    archive(db, imported(inv, people["admin"], project_a, cdx(comp("k", "kept", "1.0"), comp("o", "archived-only", "1.0"))))
    failed = inv.post(DOCS, params={"project_id": str(project_a.id)}, headers=people["admin"],
                      content=cdx({"type": "library", "bom-ref": "n", "version": "1.0"}))        # no name: failed import
    assert failed.status_code == 422 and failed.json()["detail"]["import_status"] == "failed"
    imported(inv, people["admin"], project_b, cdx(comp("k", "kept", "1.0"), comp("b", "project-b-only", "1.0")))
    other = _login(inv, tenant_b["users"][UserRole.ADMIN].email)
    imported(inv, other, tenant_b["project"], cdx(comp("k", "kept", "1.0"), comp("t", "tenant-b-only", "1.0")))
    items = listing(inv, people["viewer"], project_a)["items"]
    assert [(i["name"], i["document_count"], i["occurrence_count"]) for i in items] == [("kept", 1, 1)]


# ---------------------------------------------------------------- B. counts, timestamps, display values, licences, checksums

def test_counts_timestamps_and_newest_occurrence_display_values(db, inv, people, project_a):
    first = imported(inv, people["admin"], project_a, cdx(comp("l", "lodash", "4.17.21", purl=LODASH, group="old-group")))
    second = imported(inv, people["admin"], project_a, cdx(comp("l", "Lodash", "4.17.21", purl=LODASH, group="new-group"),
                                                           comp("l-again", "lodash", "4.17.21", purl=LODASH)))
    at(db, first, 0)
    at(db, second, 30)
    item = listing(inv, people["viewer"], project_a)["items"][0]
    assert (item["document_count"], item["occurrence_count"]) == (2, 3)
    assert item["first_seen_at"].startswith("2026-11-01T10:00") and item["last_seen_at"].startswith("2026-11-01T10:30")
    assert item["group_name"] in ("new-group", None) and item["name"] in ("Lodash", "lodash")     # both rows of the newest document
    newest = {(r["name"], r["group_name"]) for r in db.execute(text(
        "SELECT name, group_name FROM sbom_components WHERE sbom_document_id = :d"), {"d": second}).mappings()}
    assert (item["name"], item["group_name"]) in newest


def test_licences_and_checksums_are_deduplicated_and_capped(db, inv, people, project_a):
    twelve = ["MIT", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "GPL-2.0-only", "GPL-3.0-only", "LGPL-2.1-only",
              "MPL-2.0", "EPL-2.0", "Unlicense", "Zlib"]
    imported(inv, people["admin"], project_a, cdx(comp("m", "many", "1.0", licenses=twelve[:7], hashes=["ab" * 32])))
    imported(inv, people["admin"], project_a, cdx(comp("m", "many", "1.0", licenses=twelve[5:] + ["MIT OR ISC"], hashes=["ab" * 32, "cd" * 32])))
    item = listing(inv, people["viewer"], project_a)["items"][0]
    assert len(item["licenses"]) == 10 and item["licenses_truncated"] is True
    detail = inv.get(f"{API}/{item['identity_key']}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert sorted(x["value"] for x in detail["licenses"]) == sorted(twelve + ["MIT OR ISC"]) and detail["licenses_truncated"] is False
    assert {x["kind"] for x in detail["licenses"]} == {"id", "expression"}
    assert sorted(x["value"] for x in detail["checksums"]) == ["ab" * 32, "cd" * 32]
    assert {x["algorithm"] for x in detail["checksums"]} == {"SHA-256"}


# ---------------------------------------------------------------- C. search, filters, sorting, pagination

def test_search_is_case_insensitive_and_treats_wildcards_literally(db, inv, people, project_a):
    imported(inv, people["admin"], project_a, cdx(
        comp("a", "100%_done", "1"), comp("b", "1000-done", "1"), comp("c", "back\\slash", "1"), comp("d", "backXslash", "1"),
        comp("e", "lodash", "4.17.21", purl=LODASH), comp("f", "widget", "1", group="ACME-Corp")))
    names = lambda q: sorted(i["name"] for i in listing(inv, people["viewer"], project_a, q=q)["items"])   # noqa: E731
    assert names("%_") == ["100%_done"]
    assert names("0%") == ["100%_done"]
    assert names("_") == ["100%_done"]
    assert names("\\") == ["back\\slash"]
    assert names("LODASH") == ["lodash"]
    assert names("pkg:npm/") == ["lodash"]                # purl
    assert names("acme-corp") == ["widget"]               # group
    assert names("%") == ["100%_done"]
    assert names("nothing-matches") == []


def test_filters_select_entries_while_counts_stay_project_wide(db, inv, people, project_a, asset_a, asset_a2):
    with_a = imported(inv, people["admin"], project_a, cdx(comp("s", "shared", "1"), comp("o", "only-a", "1")), asset_id=asset_a.id)
    imported(inv, people["admin"], project_a, cdx(comp("s", "shared", "1"), comp("f", "fw", "1", ctype="framework")), asset_id=asset_a2.id)
    by_asset = listing(inv, people["viewer"], project_a, asset_id=asset_a.id)["items"]
    assert sorted((i["name"], i["document_count"]) for i in by_asset) == [("only-a", 1), ("shared", 2)]
    by_doc = listing(inv, people["viewer"], project_a, document_id=with_a)["items"]
    assert sorted(i["name"] for i in by_doc) == ["only-a", "shared"]
    assert [i["name"] for i in listing(inv, people["viewer"], project_a, component_type="framework")["items"]] == ["fw"]
    assert listing(inv, people["viewer"], project_a, component_type="firmware")["total"] == 0


@pytest.mark.parametrize(("sort", "order"), [("name", "asc"), ("name", "desc"), ("documents", "desc"), ("documents", "asc"),
                                             ("occurrences", "desc"), ("occurrences", "asc")])
def test_sorting_and_pagination_are_total_and_stable(db, inv, people, project_a, sort, order):
    docs = [cdx(*[comp(f"c{i}", f"pkg-{i:02d}", "1.0") for i in range(23) if i % (n + 1) == 0],
                comp("dup", "pkg-00", "1.0") if n == 0 else comp("z", "zz-extra", str(n))) for n in range(4)]
    for content in docs:
        imported(inv, people["admin"], project_a, content)
    full = listing(inv, people["viewer"], project_a, sort=sort, order=order)
    pages, offset = [], 0
    while True:
        page = listing(inv, people["viewer"], project_a, sort=sort, order=order, limit=4, offset=offset)
        assert page["total"] == full["total"]
        if not page["items"]:
            break
        pages.extend(page["items"])
        offset += 4
    assert [i["identity_key"] for i in pages] == [i["identity_key"] for i in full["items"]]
    assert len({i["identity_key"] for i in pages}) == full["total"] == 26
    column = {"name": None, "documents": "document_count", "occurrences": "occurrence_count"}[sort]
    if column:
        values = [i[column] for i in full["items"]]
        assert values == sorted(values, reverse=order == "desc")
    else:
        names = [i["name"].lower() for i in full["items"]]
        assert names == sorted(names, reverse=order == "desc")


# ---------------------------------------------------------------- D. purl version extraction in PostgreSQL

PURLS = ["pkg:npm/lodash@4.17.21", "pkg:npm/%40angular/core@17.0.1", "pkg:npm/@angular/core@17.0.1", "pkg:npm/@angular/core",
         "pkg:maven/org.apache/commons@1.2?type=jar#sub/dir", "pkg:generic/tool?url=https://x.example/a@b",
         "pkg:golang/github.com/x/y@v1.2.3", "pkg:pypi/django@4.2.7", "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
         "pkg:docker/library/nginx@sha256:244fd47e07d1004f0aed9c", "pkg:npm/no-version", "pkg:gem/rails@7.1.0#lib",
         "pkg:nuget/Newtonsoft.Json@13.0.3", "pkg:cargo/serde@1.0.193", "pkg:github/package-url/purl-spec@244fd47e07d10",
         "pkg:npm/@types/node@20.10.0?vcs_url=git%2Bhttps://x@y"]


def test_purl_version_pattern_behaves_identically_in_postgresql_and_python(db):
    for purl in PURLS:
        in_pg = db.execute(text(r"SELECT regexp_replace(:p, :pattern, '\1\2')"), {"p": purl, "pattern": PURL_VERSION_PATTERN}).scalar()
        assert in_pg == purl_without_version(purl), purl


# ---------------------------------------------------------------- E. detail and relationships

def test_detail_metadata_other_versions_and_occurrences(db, inv, people, project_a, asset_a):
    old = imported(inv, people["admin"], project_a, cdx(
        comp("l", "lodash", "4.17.21", purl=LODASH, cpe="cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*"),
        comp("l20", "lodash", "4.17.20", purl="pkg:npm/lodash@4.17.20"), comp("p", "lodash", "4.17.21", purl="pkg:pypi/lodash@4.17.21"),
        comp("s", "lodash", "1.0.0", purl="pkg:npm/%40scope/lodash@1.0.0")), asset_id=asset_a.id)
    new = imported(inv, people["admin"], project_a, cdx(comp("l", "lodash", "4.17.21", purl=LODASH), comp("l19", "lodash", "4.17.19", purl="pkg:npm/lodash@4.17.19")))
    at(db, old, 0)
    at(db, new, 10)
    key = key_of(inv, people["viewer"], project_a, LODASH)
    body = inv.get(f"{API}/{key}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert body["cpe"] is None or body["cpe"].startswith("cpe:2.3:a:lodash")        # newest occurrence has none
    assert sorted(v["version"] for v in body["other_versions"]) == ["4.17.19", "4.17.20"]
    assert body["other_versions"][0]["version"] == "4.17.19"                       # most recently seen first
    occ = body["occurrences"]
    assert occ["total"] == 2 and [o["sbom_document_id"] for o in occ["items"]] == [str(new), str(old)]
    assert occ["items"][1]["asset_id"] == str(asset_a.id) and occ["items"][1]["asset_name"] == asset_a.name
    assert occ["items"][1]["cpe"].startswith("cpe:2.3:a:lodash")
    page = inv.get(f"{API}/{key}", params={"project_id": str(project_a.id), "limit": "1", "offset": "1"}, headers=people["viewer"]).json()
    assert [o["sbom_document_id"] for o in page["occurrences"]["items"]] == [str(old)] and page["occurrences"]["total"] == 2


def test_other_versions_without_purl(db, inv, people, project_a):
    imported(inv, people["admin"], project_a, cdx(comp("a", "internal-lib", "1.0"), comp("b", "internal-lib", "2.0"),
                                                  comp("c", "internal-lib", "3.0", group="other"), comp("d", "internal-lib", "4.0",
                                                                                                     purl="pkg:generic/internal-lib@4.0")))
    items = listing(inv, people["viewer"], project_a, q="internal-lib")["items"]
    one = next(i for i in items if i["version"] == "1.0" and i["purl"] is None and i["group_name"] is None)
    body = inv.get(f"{API}/{one['identity_key']}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert [v["version"] for v in body["other_versions"]] == ["2.0"]


def test_relationships_across_documents_with_unresolved_ends(db, inv, people, project_a):
    deps = [{"ref": "app", "dependsOn": ["lodash", "pkg:npm/ghost@1"]}, {"ref": "ghost-source", "dependsOn": ["lodash"]}]
    for n in range(2):
        imported(inv, people["admin"], project_a, cdx(comp("app", "app", "1.0"), comp("lodash", "lodash", "4.17.21", purl=LODASH),
                                                      comp(f"extra{n}", f"extra{n}", "1"),
                                                      deps=deps if n == 0 else deps[:1]))
    app_key = next(i["identity_key"] for i in listing(inv, people["viewer"], project_a, q="app")["items"] if i["name"] == "app")
    lodash_key = key_of(inv, people["viewer"], project_a, LODASH)
    out = inv.get(f"{API}/{app_key}/relationships", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert out["direction"] == "dependencies"
    rows = {(r["resolution"], r["related_identity_key"], r["related_reference"]): r for r in out["items"]}
    resolved = next(r for r in out["items"] if r["resolution"] == "resolved")
    assert resolved["related_identity_key"] == lodash_key and resolved["document_count"] == 2 and resolved["related_purl"] == LODASH
    unresolved = [r for r in out["items"] if r["resolution"] == "unresolved"]
    assert [(r["related_reference"], r["related_identity_key"], r["related_name"], r["document_count"]) for r in unresolved] == \
           [("pkg:npm/ghost@1", None, None, 2)]
    assert out["total"] == len(rows) == 2
    into = inv.get(f"{API}/{lodash_key}/relationships", params={"project_id": str(project_a.id), "direction": "dependents"},
                   headers=people["viewer"]).json()
    assert sorted((r["resolution"], r["related_name"] or r["related_reference"], r["document_count"]) for r in into["items"]) == \
           [("resolved", "app", 2), ("unresolved", "ghost-source", 1)]


# ---------------------------------------------------------------- F. RBAC, isolation, read-only, audit

def test_roles_and_isolation_on_every_endpoint(db, inv, people, project_a, project_b, tenant_b):
    imported(inv, people["admin"], project_a, cdx(comp("l", "lodash", "4.17.21", purl=LODASH)))
    key = key_of(inv, people["admin"], project_a, LODASH)
    other = _login(inv, tenant_b["users"][UserRole.ADMIN].email)
    paths = ["", f"/{key}", f"/{key}/relationships"]
    for path in paths:
        url, params = API + path, {"project_id": str(project_a.id)}
        for who in ("admin", "analyst", "viewer"):
            assert inv.get(url, params=params, headers=people[who]).status_code == 200, (who, path)
        for headers in (people["outsider"], other):
            r = inv.get(url, params=params, headers=headers)
            assert r.status_code == 404 and "lodash" not in r.text, path
        assert inv.get(url, params=params, headers=people["super_admin"]).status_code == 403
        assert inv.get(url, params=params).status_code == 401
    # The same identity in another project is a separate, independent entry.
    imported(inv, people["admin"], project_b, cdx(comp("l", "lodash", "4.17.21", purl=LODASH)))
    for project in (project_a, project_b):
        assert listing(inv, people["admin"], project)["items"][0]["document_count"] == 1
    assert inv.get(f"{API}/{'e' * 64}", params={"project_id": str(project_a.id)}, headers=people["admin"]).status_code == 404


def test_inventory_reads_write_nothing_and_are_not_audited(db, inv, people, project_a):
    imported(inv, people["admin"], project_a, cdx(comp("a", "app", "1"), comp("l", "lodash", "4.17.21", purl=LODASH),
                                                  deps=[{"ref": "a", "dependsOn": ["l"]}]))
    key = key_of(inv, people["viewer"], project_a, LODASH)

    def state():
        return (db.scalar(text("SELECT count(*) FROM audit_events")), db.scalar(text("SELECT count(*) FROM sbom_documents")),
                db.scalar(text("SELECT count(*) FROM sbom_components")), db.scalar(text("SELECT count(*) FROM sbom_dependencies")))

    before = state()
    for path, params in (("", {}), (f"/{key}", {}), (f"/{key}/relationships", {"direction": "dependents"})):
        assert inv.get(API + path, params={"project_id": str(project_a.id), **params}, headers=people["viewer"]).status_code == 200
        for method in ("post", "put", "patch", "delete"):
            assert getattr(inv, method)(API + path, params={"project_id": str(project_a.id)}, headers=people["admin"]).status_code == 405
    assert state() == before


# ---------------------------------------------------------------- G. RLS: the inventory SQL as vapt360_app

def test_rls_hides_other_tenants_from_the_inventory_sql_itself(db, inv, people, project_a, admin, tenant_b):
    imported(inv, people["admin"], project_a, cdx(comp("a", "app", "1"), comp("l", "lodash", "4.17.21", purl=LODASH),
                                                  deps=[{"ref": "a", "dependsOn": ["l"]}]))
    key = key_of(inv, people["admin"], project_a, LODASH)
    args = dict(q=None, component_type=None, asset_id=None, document_id=None, sort="name", order="asc", limit=50, offset=0)
    with AsRole(db, org=admin.organization_id):
        repo = SqlAlchemySbomRepository(db)
        assert repo.list_inventory(project_a.id, **args)[1] == 2
        detail = repo.component_detail(project_a.id, key, limit=50, offset=0)
        assert detail["document_count"] == 1 and detail["occurrences"]["total"] == len(detail["occurrences"]["items"]) == 1
        assert repo.list_component_relationships(project_a.id, key, direction="dependents", limit=50, offset=0)[1] == 1
    # Project authorisation bypassed on purpose: RLS alone must hide organisation A's rows.
    for org, scope in ((tenant_b["org"].id, "tenant"), (None, "platform"), (None, "auth"), (None, "none"), (None, "worker")):
        with AsRole(db, org=org, scope=scope):
            repo = SqlAlchemySbomRepository(db)
            assert repo.list_inventory(project_a.id, **args) == ([], 0), scope
            assert repo.component_detail(project_a.id, key, limit=50, offset=0) is None
            assert repo.list_component_relationships(project_a.id, key, direction="dependents", limit=50, offset=0) is None


def test_least_privilege_is_unchanged(db, inv, people, project_a, admin):
    imported(inv, people["admin"], project_a, cdx(comp("l", "lodash", "4.17.21", purl=LODASH)))
    priv = lambda role, table, p: db.scalar(text("SELECT has_table_privilege(:r, :t, :p)"), {"r": role, "t": table, "p": p})   # noqa: E731
    for table, allowed in (("sbom_components", {"SELECT", "INSERT"}), ("sbom_dependencies", {"SELECT", "INSERT"}),
                           ("sbom_documents", {"SELECT", "INSERT", "UPDATE", "DELETE"}), ("assets", {"SELECT"})):
        for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"):
            if table == "assets" and p != "SELECT":
                continue
            assert priv("vapt360_app", table, p) is (p in allowed), (table, p)
            if table.startswith("sbom"):
                assert priv("vapt360_worker", table, p) is False, (table, p)
    with AsRole(db, role="vapt360_worker", org=admin.organization_id, scope="tenant"):
        with pytest.raises(DBAPIError):
            SqlAlchemySbomRepository(db).list_inventory(project_a.id, q=None, component_type=None, asset_id=None, document_id=None,
                                                        sort="name", order="asc", limit=1, offset=0)


# ---------------------------------------------------------------- H/I. committed data, application-role sessions

def _store(test_engine, ids, content: bytes) -> None:
    s = _tenant_session(test_engine, ids)
    try:
        upload = service.UploadedFile(file_name="cp5b.cdx.json", media_type="application/json", content=content, sha256=_sha(content))
        result = service.parse_and_store(SqlAlchemySbomRepository(s), user=s.get(User, ids.user), project_id=ids.project,
                                         asset_id=None, upload=upload, limits=DEFAULT_LIMITS)
        assert not result.failed
    finally:
        s.close()


def test_full_stack_inventory_through_application_role_sessions(test_engine, committed_tenant, as_application_role):
    ids = committed_tenant
    with TestClient(_http_app(test_engine)) as http:
        headers = _login(http, ids.email)
        for n in range(2):
            r = http.post(DOCS, params={"project_id": str(ids.project)}, headers=headers,
                          content=cdx(comp("a", "app", "1"), comp("l", "lodash", "4.17.21", purl=LODASH), comp(f"x{n}", f"x{n}", "1"),
                                      deps=[{"ref": "a", "dependsOn": ["l"]}]))
            assert r.status_code == 201, r.text
        body = http.get(API, params={"project_id": str(ids.project)}, headers=headers).json()
        assert body["total"] == 4
        lodash = next(i for i in body["items"] if i["purl"] == LODASH)
        assert lodash["document_count"] == 2
        detail = http.get(f"{API}/{lodash['identity_key']}", params={"project_id": str(ids.project)}, headers=headers).json()
        assert detail["occurrences"]["total"] == 2
        rel = http.get(f"{API}/{lodash['identity_key']}/relationships", params={"project_id": str(ids.project), "direction": "dependents"},
                       headers=headers).json()
        assert [(r["related_name"], r["document_count"]) for r in rel["items"]] == [("app", 2)]
    with _owner_mode(), Session(bind=test_engine) as check:
        events = [e["event_type"] for e in _audit_rows(check, project_id=str(ids.project))]
        assert events.count("sbom.imported") == 2 and len(events) == 2       # reads added no audit events


def test_concurrent_imports_are_never_partly_visible_to_inventory_reads(test_engine, committed_tenant, as_application_role):
    ids = committed_tenant
    writers, size = 3, 300
    contents = [cdx(*[comp(f"u{n}-{i}", f"cp5b-u{n}-{i:02d}", "1.0") for i in range(size)], comp(f"shared-{n}", "cp5b-shared", "1.0"))
                for n in range(writers)]
    done = threading.Event()
    errors: list[BaseException] = []
    seen: list[tuple[list[int], int]] = []
    args = dict(component_type=None, asset_id=None, document_id=None, sort="name", order="asc", limit=1, offset=0)

    def write(n, content):
        try:
            time.sleep(0.4 * n)                 # staggered: reads land between commits
            _store(test_engine, ids, content)
        except BaseException as exc:            # asserted below
            errors.append(exc)

    def read():
        s = _tenant_session(test_engine, ids)
        try:
            deadline = time.monotonic() + WAIT
            while time.monotonic() < deadline:
                repo = SqlAlchemySbomRepository(s)
                per_doc = [repo.list_inventory(ids.project, q=f"cp5b-u{n}-", **args)[1] for n in range(writers)]
                shared = repo.list_inventory(ids.project, q="cp5b-shared", **args)[0]
                seen.append((per_doc, shared[0]["document_count"] if shared else 0))
                s.rollback()
                if done.is_set():
                    break
        except BaseException as exc:
            errors.append(exc)
        finally:
            s.close()

    reader = threading.Thread(target=read)
    threads = [threading.Thread(target=write, args=(n, c)) for n, c in enumerate(contents)]
    reader.start()
    for t in threads:
        t.start()
    for t in threads:
        t.join(WAIT)
    done.set()
    reader.join(WAIT)
    assert not errors, errors
    assert not reader.is_alive() and not any(t.is_alive() for t in threads)
    assert seen, "the reader never completed a read"
    partial = [s for s in seen if any(count not in (0, size) for count in s[0])]
    assert partial == [], f"an import was partly visible: {partial[:3]}"
    shared_counts = [s[1] for s in seen]
    assert shared_counts == sorted(shared_counts), "a document count went down"
    print(f"concurrency: {len(seen)} reads during {writers} imports; shared document_count progression {sorted(set(shared_counts))}")
    final = SqlAlchemySbomRepository(_tenant_session(test_engine, ids))
    try:
        assert final.list_inventory(ids.project, q="cp5b-", **args)[1] == writers * size + 1
    finally:
        final.db.close()


class _CommitAroundEveryStatement:
    """Session proxy: commits `hook` (a concurrent import) right after EVERY statement the
    inventory repository issues, i.e. at every point between two statements of one request."""

    def __init__(self, inner: Session, hook) -> None:
        self.inner, self.hook, self.fired = inner, hook, 0

    def _after(self):
        self.fired += 1
        self.hook()

    def scalar(self, stmt):
        value = self.inner.scalar(stmt)
        self._after()
        return value

    def execute(self, stmt, *args, **kwargs):
        rows = self.inner.execute(stmt, *args, **kwargs).mappings().all()     # materialised before the concurrent commit
        self._after()
        return _Buffered(rows)

    def __getattr__(self, name):
        return getattr(self.inner, name)


class _Buffered:
    def __init__(self, rows) -> None:
        self.rows = rows

    def mappings(self):
        return self

    def first(self):
        return self.rows[0] if self.rows else None

    def __iter__(self):
        return iter(self.rows)


def _interleaved_app(test_engine, ids, make_content):
    from app.modules.sbom.routes import get_repository

    app = _http_app(test_engine)
    proxies: list[_CommitAroundEveryStatement] = []

    def interleaved(db: Session = Depends(get_db)):
        proxy = _CommitAroundEveryStatement(db, lambda: _store(test_engine, ids, make_content()))
        proxies.append(proxy)
        return SqlAlchemySbomRepository(proxy)

    app.dependency_overrides[get_repository] = interleaved
    return app, proxies


def test_list_total_and_page_come_from_one_snapshot(test_engine, committed_tenant, as_application_role):
    ids = committed_tenant
    _store(test_engine, ids, cdx(*[comp(f"a{i}", f"cp5b-snap-a{i}", "1.0") for i in range(5)]))
    counter = iter(range(100))

    def later():
        n = next(counter)
        return cdx(*[comp(f"b{n}-{i}", f"cp5b-snap-b{n}-{i}", "1.0") for i in range(3)])

    app, proxies = _interleaved_app(test_engine, ids, later)
    with TestClient(app) as http:
        headers = _login(http, ids.email)
        first = http.get(API, params={"project_id": str(ids.project), "q": "cp5b-snap-"}, headers=headers).json()
        second = http.get(API, params={"project_id": str(ids.project), "q": "cp5b-snap-"}, headers=headers).json()
    print(f"snapshot consistency (list): total={first['total']} items={len(first['items'])}; "
          f"next request total={second['total']} items={len(second['items'])}; statements per request={proxies[0].fired}")
    assert proxies[0].fired >= 1                                   # a concurrent import really committed during the request
    assert first["total"] == len(first["items"]) == 5             # the concurrent import is not half-visible
    assert second["total"] == len(second["items"]) == 8           # the next request sees it completely


def test_detail_occurrence_total_matches_its_page_and_entry_under_concurrent_imports(test_engine, committed_tenant, as_application_role):
    ids = committed_tenant
    for n in range(2):
        _store(test_engine, ids, cdx(comp("l", "lodash", "4.17.21", purl=LODASH), comp(f"x{n}", f"cp5b-detail-x{n}", "1")))
    counter = iter(range(100))

    def later():
        n = next(counter)
        return cdx(comp("l", "lodash", "4.17.21", purl=LODASH), comp(f"y{n}", f"cp5b-detail-y{n}", "1"))

    app, proxies = _interleaved_app(test_engine, ids, later)
    with TestClient(app) as http:
        headers = _login(http, ids.email)
        key = http.get(API, params={"project_id": str(ids.project), "q": "lodash"}, headers=headers).json()["items"][0]["identity_key"]
        before = len(proxies)
        body = http.get(f"{API}/{key}", params={"project_id": str(ids.project)}, headers=headers).json()
    detail_proxy = proxies[before]
    occ = body["occurrences"]
    print(f"snapshot consistency (detail): statements={detail_proxy.fired} occurrence_count={body['occurrence_count']} "
          f"document_count={body['document_count']} occurrences.total={occ['total']} items={len(occ['items'])}")
    assert detail_proxy.fired == 2                                 # identity basis, then the single detail statement
    assert body["occurrence_count"] == occ["total"] == len(occ["items"]) == body["document_count"]
    assert body["occurrence_count"] >= 3                           # includes the import committed between the two statements


def test_search_matching_one_occurrence_keeps_project_wide_counts_in_postgresql(db, inv, people, project_a):
    licences = ["MIT", "ISC", "Apache-2.0", "MPL-2.0", "Zlib"]
    for n in range(5):
        doc = imported(inv, people["admin"], project_a, cdx(comp("l", "special-build" if n == 2 else "lodash", "4.17.21", purl=LODASH,
                                                                 licenses=[licences[n]], hashes=[f"{n:02d}" * 32])))
        at(db, doc, n)
    items = listing(inv, people["viewer"], project_a, q="special")["items"]
    assert len(items) == 1 and (items[0]["document_count"], items[0]["occurrence_count"]) == (5, 5)
    assert items[0]["first_seen_at"].startswith("2026-11-01T10:00") and items[0]["last_seen_at"].startswith("2026-11-01T10:04")
    assert sorted(x["value"] for x in items[0]["licenses"]) == sorted(licences)
    detail = inv.get(f"{API}/{items[0]['identity_key']}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert detail["occurrences"]["total"] == len(detail["occurrences"]["items"]) == 5 and len(detail["checksums"]) == 5


def test_purl_prefilter_like_semantics_in_postgresql_match_the_tested_model(db):
    from app.modules.sbom.repository import purl_version_prefix
    from tests.test_sbom_inventory_api import PREFILTER_CASES, _like

    for entry, same, different in PREFILTER_CASES:
        prefix = purl_version_prefix(purl_without_version(entry))
        for candidate in [*same, *different]:
            in_pg = db.execute(text("SELECT CAST(:c AS text) LIKE CAST(:p AS text) ESCAPE E'\\\\'"),
                               {"c": candidate, "p": prefix}).scalar()
            assert in_pg is _like(prefix, candidate), (prefix, candidate)


# ---------------------------------------------------------------- J. filter matrix against an independent reference (5B filter optimisation)

def _reference(db, project_id, *, q=None, component_type=None, asset_id=None, document_id=None) -> dict[str, dict]:
    """The inventory semantics computed in Python from the raw rows (table owner: no RLS, no repository SQL)."""
    rows = db.execute(text(
        "SELECT c.identity_key, c.name, c.group_name, c.purl, c.component_type, c.sbom_document_id, d.asset_id, d.imported_at, c.licenses "
        "FROM sbom_components c JOIN sbom_documents d ON d.id = c.sbom_document_id "
        "WHERE c.project_id = :p AND d.project_id = :p AND d.archived_at IS NULL AND d.import_status = 'completed'"), {"p": project_id}).mappings().all()
    groups: dict[str, list] = {}
    for r in rows:
        groups.setdefault(r["identity_key"], []).append(r)
    needle = q.casefold() if q else None
    checks = []
    if needle is not None:
        checks.append(lambda r: any(needle in (v or "").casefold() for v in (r["name"], r["group_name"], r["purl"])))
    if component_type is not None:
        checks.append(lambda r: r["component_type"] == component_type)
    if asset_id is not None:
        checks.append(lambda r: r["asset_id"] == asset_id)
    if document_id is not None:
        checks.append(lambda r: r["sbom_document_id"] == document_id)
    out = {}
    for key, occ in groups.items():
        if all(any(check(r) for r in occ) for check in checks):          # each filter by SOME occurrence
            out[key] = {"document_count": len({r["sbom_document_id"] for r in occ}), "occurrence_count": len(occ),
                        "first_seen_at": min(r["imported_at"] for r in occ), "last_seen_at": max(r["imported_at"] for r in occ),
                        "licenses": sorted({x["value"] for r in occ for x in r["licenses"]})}
    return out


def test_filter_matrix_matches_an_independent_reference(db, inv, people, project_a, project_b, asset_a, asset_a2, tenant_b):
    d1 = imported(inv, people["admin"], project_a, cdx(
        comp("l", "lodash", "4.17.21", purl=LODASH, licenses=["MIT"]), comp("w", "widget-100%_x", "1", ctype="framework"),
        comp("a", "alpha", "1", licenses=["ISC"])), asset_id=asset_a.id)
    d2 = imported(inv, people["admin"], project_a, cdx(
        comp("l", "Lodash-Search-Hit", "4.17.21", purl=LODASH, ctype="framework", licenses=["Apache-2.0"]), comp("b", "beta", "1"),
        comp("w", "widget-100%_x", "1")), asset_id=asset_a2.id)
    d3 = imported(inv, people["admin"], project_a, cdx(comp("l", "lodash", "4.17.21", purl=LODASH, licenses=["Zlib"]),
                                                       comp("g", "gamma", "1", ctype="application"), comp("s", "search-hit-solo", "1")))
    for n, doc in enumerate((d1, d2, d3)):
        at(db, doc, n)
    archive(db, imported(inv, people["admin"], project_a, cdx(comp("l", "lodash", "4.17.21", purl=LODASH, licenses=["GPL-3.0-only"]),
                                                              comp("z", "search-hit-archived", "1"))))
    imported(inv, people["admin"], project_b, cdx(comp("l", "Lodash-Search-Hit", "4.17.21", purl=LODASH), comp("a", "alpha", "1")))
    other = _login(inv, tenant_b["users"][UserRole.ADMIN].email)
    imported(inv, other, tenant_b["project"], cdx(comp("l", "Lodash-Search-Hit", "4.17.21", purl=LODASH, ctype="framework")))
    cases = {
        "search": {"q": "search-hit"}, "asset": {"asset_id": asset_a.id}, "document": {"document_id": d3},
        "type": {"component_type": "framework"}, "asset_and_search": {"asset_id": asset_a.id, "q": "search-hit"},
        "document_and_search": {"document_id": d1, "q": "SEARCH-HIT"}, "asset_and_type": {"asset_id": asset_a.id, "component_type": "framework"},
        "all_filters": {"q": "search-hit", "component_type": "framework", "asset_id": asset_a2.id, "document_id": d2},
        "no_match": {"q": "zzz-no-such-component"}, "special_percent_underscore": {"q": "100%_"}, "special_percent": {"q": "%"},
        "special_underscore": {"q": "_"}, "unfiltered": {},
    }
    expected_keys = {}
    for name, filters in cases.items():
        expected = _reference(db, project_a.id, **filters)
        body = listing(inv, people["viewer"], project_a, **filters)
        got = {i["identity_key"]: i for i in body["items"]}
        assert body["total"] == len(expected) == len(got), (name, body["total"], len(expected))
        assert set(got) == set(expected), name                                       # no false positives or negatives
        for key, ref in expected.items():
            item = got[key]
            assert (item["document_count"], item["occurrence_count"]) == (ref["document_count"], ref["occurrence_count"]), (name, key)
            assert datetime.fromisoformat(item["first_seen_at"].replace("Z", "+00:00")) == ref["first_seen_at"], (name, key)
            assert datetime.fromisoformat(item["last_seen_at"].replace("Z", "+00:00")) == ref["last_seen_at"], (name, key)
            assert sorted(x["value"] for x in item["licenses"]) == ref["licenses"], (name, key)
        expected_keys[name] = set(expected)
    lodash = key_of(inv, people["viewer"], project_a, LODASH)
    # the combined cases can only match the lodash entry through DIFFERENT occurrences
    for name in ("asset_and_search", "document_and_search", "asset_and_type", "all_filters"):
        assert lodash in expected_keys[name], name
    entry = next(i for i in listing(inv, people["viewer"], project_a, q="search-hit", asset_id=asset_a.id)["items"] if i["identity_key"] == lodash)
    assert (entry["document_count"], entry["occurrence_count"]) == (3, 3)           # project-wide, archived excluded
    assert sorted(x["value"] for x in entry["licenses"]) == ["Apache-2.0", "MIT", "Zlib"]
    # "widget-100%_x" is purl-less as a framework (d1) and as a library (d2): type is part of its identity -> two entries
    assert expected_keys["no_match"] == set() and len(expected_keys["special_percent_underscore"]) == 2
    assert expected_keys["special_percent"] == expected_keys["special_percent_underscore"]       # "%" matched literally
    detail = inv.get(f"{API}/{lodash}", params={"project_id": str(project_a.id)}, headers=people["viewer"]).json()
    assert detail["occurrences"]["total"] == 3 and sorted(x["value"] for x in detail["licenses"]) == ["Apache-2.0", "MIT", "Zlib"]
    # other projects and tenants never leak into project A, whatever the filter
    assert listing(inv, people["viewer"], project_a, q="search-hit")["total"] == len(expected_keys["search"])
    for headers in (people["outsider"], other):
        assert inv.get(API, params={"project_id": str(project_a.id), "q": "search-hit"}, headers=headers).status_code == 404


# ---------------------------------------------------------------- D-09: file entries are listed only on request

def test_file_components_are_hidden_from_the_inventory_by_default_but_kept(db, inv, people, project_a):
    """Syft lists every file of an image as a `file` component. The inventory lists packages unless file entries are
    asked for; total and pages agree; the rows stay stored and visible in the document."""
    doc = imported(inv, people["admin"], project_a, cdx(
        comp("p1", "apt", "2.6.1", purl="pkg:deb/debian/apt@2.6.1?arch=amd64&distro=debian-12"),
        comp("p2", "apt-utils", "2.6.1", purl="pkg:deb/debian/apt-utils@2.6.1?arch=amd64&distro=debian-12"),
        *[comp(f"f{i}", f"/usr/lib/apt/methods/apt-file-{i}", ctype="file") for i in range(3)],
        comp("f-etc", "/etc/apt/sources.list.d/debian.sources", ctype="file")))
    default = listing(inv, people["viewer"], project_a, q="apt")
    assert [i["name"] for i in default["items"]] == ["apt", "apt-utils"] and default["total"] == 2
    every = listing(inv, people["viewer"], project_a, q="apt", include_files="true")
    assert every["total"] == 6 and {i["component_type"] for i in every["items"]} == {"library", "file"}
    explicit = listing(inv, people["viewer"], project_a, component_type="file")      # asking for files lists them
    assert explicit["total"] == 4 and {i["component_type"] for i in explicit["items"]} == {"file"}
    page1 = listing(inv, people["viewer"], project_a, q="apt", include_files="true", limit=4, offset=0)
    page2 = listing(inv, people["viewer"], project_a, q="apt", include_files="true", limit=4, offset=4)
    assert page1["total"] == page2["total"] == 6 and len(page1["items"]) == 4 and len(page2["items"]) == 2
    assert not {i["identity_key"] for i in page1["items"]} & {i["identity_key"] for i in page2["items"]}
    unfiltered = listing(inv, people["viewer"], project_a)
    assert unfiltered["total"] == 2                                         # no search: packages only, too
    stored = db.scalar(text("SELECT count(*) FROM sbom_components WHERE sbom_document_id = :d AND component_type = 'file'"),
                       {"d": doc})
    assert stored == 4                                                      # nothing deleted
    r = inv.get(f"{DOCS}/{doc}/components", params={"limit": "200"}, headers=people["viewer"])
    assert r.status_code == 200 and r.json()["total"] == 6                  # the document view still lists every component
    file_key = next(i["identity_key"] for i in explicit["items"])
    detail = inv.get(f"{API}/{file_key}", params={"project_id": str(project_a.id)}, headers=people["viewer"])
    assert detail.status_code == 200                                        # a file entry is still reachable directly
