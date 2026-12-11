"""Project-wide SBOM component inventory (checkpoint 5A). Database-free: run with --noconftest.

Three layers, none of which connects to a database:

* Routes: the real FastAPI routes and role guards with the in-memory doubles
  of tests/sbom_api_support.py, extended by `InventoryRepository`, a Python
  reference implementation of the inventory semantics (active documents only,
  one entry per identity_key, filters select entries, counts cover all
  occurrences). The request session is an ExplodingSession.
* SQL: the statements of app/modules/sbom/repository.py compiled for
  PostgreSQL and inspected (project scoping, active-document condition,
  grouping, escaping, bound parameters, sort allow-list).
* Repository: SqlAlchemySbomRepository against a recording fake session
  (statement count per request: no N+1, no query after a 404).

What PostgreSQL itself returns for these statements is checked in the
separate real-database checkpoint (5B).
"""
from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.sbom import SbomDocument
from app.modules import mount_enabled_modules
from app.modules.sbom import repository as R
from app.modules.sbom.normalization.components import identity_key as make_identity_key
from app.services.access_service import Need
from tests.sbom_api_support import ExplodingSession, FakeAccess, InMemorySbomRepository, World, make_user

API = "/api/v1/sbom/components"
T0 = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
SECRET = "INVENTORY-SECRET-9d1e"


# ---------------------------------------------------------------- reference implementation (Python)

class InventoryRepository(InMemorySbomRepository):
    """The inventory semantics in Python, over committed rows; records every call."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    def _active(self, project_id):
        return {d.id: d for d in self.documents.values()
                if d.project_id == project_id and d.import_status == "completed" and d.archived_at is None}

    def _groups(self, project_id):
        docs = self._active(project_id)
        groups: dict[str, list[dict]] = {}
        for c in self.components:
            if c["project_id"] == project_id and c["sbom_document_id"] in docs:
                groups.setdefault(c["identity_key"], []).append(c)
        return docs, groups

    @staticmethod
    def _latest(docs, rows):
        return sorted(rows, key=lambda c: (-docs[c["sbom_document_id"]].imported_at.timestamp(), c["id"].int))[0]

    def _entry(self, docs, key, rows, *, detail=False, license_cap=R.MAX_INVENTORY_LICENSES):
        latest = self._latest(docs, rows)
        dates = [docs[c["sbom_document_id"]].imported_at for c in rows]
        licenses, truncated = R.distinct_licenses(
            sorted((x for c in rows for x in c["licenses"]), key=lambda x: (x.get("kind", ""), x.get("value", ""))), license_cap)
        entry = {"identity_key": key, "name": latest["name"], "group_name": latest["group_name"], "version": latest["version"],
                 "component_type": latest["component_type"], "purl": latest["purl"],
                 "document_count": len({c["sbom_document_id"] for c in rows}), "occurrence_count": len(rows),
                 "first_seen_at": min(dates), "last_seen_at": max(dates), "licenses": licenses, "licenses_truncated": truncated}
        if detail:
            checksums, ctrunc = R.distinct_checksums([x for c in rows for x in c["checksums"]], R.MAX_DETAIL_CHECKSUMS)
            entry.update(cpe=latest["cpe"], supplier=latest["supplier"], publisher=latest["publisher"],
                         description=latest["description"], checksums=checksums, checksums_truncated=ctrunc)
        return entry

    def list_inventory(self, project_id, *, q, component_type, asset_id, document_id, sort, order, limit, offset,
                       include_files=True):
        self.calls.append("list_inventory")
        self.last_inventory_args = dict(q=q, component_type=component_type, asset_id=asset_id, document_id=document_id,
                                        sort=sort, order=order, limit=limit, offset=offset, include_files=include_files)
        docs, groups = self._groups(project_id)
        needle = q.casefold() if q else None

        def qualifies(rows):
            return ((needle is None or any(needle in (v or "").casefold() for c in rows for v in (c["name"], c["group_name"], c["purl"])))
                    and (component_type is None or any(c["component_type"] == component_type for c in rows))
                    and (asset_id is None or any(docs[c["sbom_document_id"]].asset_id == asset_id for c in rows))
                    and (document_id is None or any(c["sbom_document_id"] == document_id for c in rows)))

        entries = [self._entry(docs, k, rows) for k, rows in groups.items() if qualifies(rows)]
        if not include_files and component_type is None:                 # D-09: the entry's current type
            entries = [e for e in entries if e["component_type"] != "file"]
        sign = 1 if order == "asc" else -1
        if sort == "name":
            entries.sort(key=lambda e: e["identity_key"])
            entries.sort(key=lambda e: ((e["version"] is None), e["version"] or ""), reverse=sign < 0)
            entries.sort(key=lambda e: e["name"].lower(), reverse=sign < 0)
        else:
            column = {"documents": "document_count", "occurrences": "occurrence_count"}[sort]
            entries.sort(key=lambda e: (e["name"].lower(), e["identity_key"]))
            entries.sort(key=lambda e: e[column], reverse=sign < 0)
        return entries[offset:offset + limit], len(entries)

    def _inventory_component(self, project_id, identity_key):
        docs, groups = self._groups(project_id)
        rows = groups.get(identity_key)
        return self._entry(docs, identity_key, rows, detail=True, license_cap=R.MAX_DETAIL_LICENSES) if rows else None

    def _exists(self, project_id, identity_key):
        return identity_key in self._groups(project_id)[1]

    def _occurrences(self, project_id, identity_key, *, limit, offset):
        docs, groups = self._groups(project_id)
        rows = sorted(groups.get(identity_key, []), key=lambda c: (-docs[c["sbom_document_id"]].imported_at.timestamp(),
                                                                   str(c["sbom_document_id"]), c["ordinal"]))
        out = []
        for c in rows[offset:offset + limit]:
            d = docs[c["sbom_document_id"]]
            out.append({"component_id": c["id"], "sbom_document_id": d.id, "document_name": d.document_name, "file_name": d.file_name,
                        "original_format": d.original_format, "serialization": d.serialization,
                        "specification_version": d.specification_version, "asset_id": d.asset_id,
                        "asset_name": getattr(self, "asset_names", {}).get(d.asset_id), "imported_at": d.imported_at,
                        **{k: c[k] for k in ("ordinal", "source_reference", "name", "version", "group_name", "component_type",
                                             "purl", "cpe", "licenses", "checksums")}})
        return out

    def _other_versions(self, project_id, component):
        docs, groups = self._groups(project_id)
        out = []
        for key, rows in groups.items():
            if key == component["identity_key"]:
                continue
            latest = self._latest(docs, rows)
            if component.get("purl"):
                match = any(c["purl"] and R.purl_without_version(c["purl"]) == R.purl_without_version(component["purl"]) for c in rows)
            else:
                match = any(c["purl"] is None and c["name"] == component["name"] and c["group_name"] == component.get("group_name")
                            and c["component_type"] == component.get("component_type") for c in rows)
            if match:
                out.append({"identity_key": key, "version": latest["version"], "purl": latest["purl"],
                            "document_count": len({c["sbom_document_id"] for c in rows}),
                            "last_seen_at": max(docs[c["sbom_document_id"]].imported_at for c in rows)})
        out.sort(key=lambda v: v["identity_key"])
        out.sort(key=lambda v: v["last_seen_at"], reverse=True)
        return out[:R.MAX_OTHER_VERSIONS], len(out) > R.MAX_OTHER_VERSIONS

    # --- the repository interface (checkpoint 5B remediation shape)
    def component_detail(self, project_id, identity_key, *, limit, offset):
        self.calls.append("component_detail")
        entry = self._inventory_component(project_id, identity_key)
        if entry is None:
            return None
        versions, truncated = self._other_versions(project_id, entry)
        return {**entry, "other_versions": versions, "other_versions_truncated": truncated,
                "occurrences": {"items": self._occurrences(project_id, identity_key, limit=limit, offset=offset),
                                "total": entry["occurrence_count"], "limit": limit, "offset": offset}}

    def list_component_relationships(self, project_id, identity_key, *, direction, limit, offset):
        self.calls.append("list_component_relationships")
        if not self._exists(project_id, identity_key):
            return None
        return self._relationships(project_id, identity_key, direction=direction, limit=limit, offset=offset)

    def _relationships(self, project_id, identity_key, *, direction, limit, offset):
        docs, _ = self._groups(project_id)
        components = {c["id"]: c for c in self.components if c["project_id"] == project_id}
        own_col, other_col, ref_col = (("source_component_id", "target_component_id", "target_reference") if direction == "dependencies"
                                       else ("target_component_id", "source_component_id", "source_reference"))
        grouped: dict[tuple, list] = {}
        for d in self.dependencies:
            if d["project_id"] != project_id or d["sbom_document_id"] not in docs:
                continue
            own = components.get(d[own_col])
            if own is None or own["identity_key"] != identity_key:
                continue
            other = components.get(d[other_col])
            key = (d["relationship_type"], other["identity_key"] if other else None, None if other else d[ref_col])
            grouped.setdefault(key, []).append((d, other))
        rows = []
        for (rel, other_key, _), items in grouped.items():
            d, other = sorted(items, key=lambda i: (-docs[i[0]["sbom_document_id"]].imported_at.timestamp(), i[0]["id"].int))[0]
            rows.append({"relationship_type": rel, "related_identity_key": other_key, "related_reference": d[ref_col],
                         "resolution": "resolved" if other_key else "unresolved",
                         **{f"related_{k}": (other[k] if other else None) for k in ("name", "version", "group_name", "component_type", "purl")},
                         "document_count": len({i[0]["sbom_document_id"] for i in items})})
        rows.sort(key=lambda r: (r["relationship_type"], r["related_identity_key"] is None, (r["related_name"] or "~").lower(),
                                 r["related_reference"]))
        return rows[offset:offset + limit], len(rows)


# ---------------------------------------------------------------- fixtures and builders

@pytest.fixture
def env():
    world = World()
    project = world.project(world.org_a)
    sibling = world.project(world.org_a)
    foreign = world.project(world.org_b)
    users = {
        "admin": make_user(UserRole.ADMIN, world.org_a),
        "analyst": make_user(UserRole.ANALYST, world.org_a),
        "viewer": make_user(UserRole.VIEWER, world.org_a),
        "outsider": make_user(UserRole.ANALYST, world.org_a),
        "foreign_admin": make_user(UserRole.ADMIN, world.org_b),
        "super_admin": make_user(UserRole.SUPER_ADMIN, world.org_a),
    }
    world.join(project, users["analyst"], "analyst")
    world.join(project, users["viewer"], "viewer")
    world.join(sibling, users["outsider"], "analyst")
    return SimpleNamespace(world=world, repo=InventoryRepository(), access=FakeAccess(world), project=project,
                           sibling=sibling, foreign=foreign, asset=world.asset(project), sibling_asset=world.asset(sibling), **users)


def client(env, who: str | None = "viewer", *, raise_server_exceptions: bool = True) -> TestClient:
    from app.modules.sbom.routes import get_access, get_repository

    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": True}))
    app.include_router(router)
    app.dependency_overrides[get_repository] = lambda: env.repo
    app.dependency_overrides[get_access] = lambda: env.access
    app.dependency_overrides[get_db] = lambda: ExplodingSession()
    if who is not None:
        user = getattr(env, who)
        app.dependency_overrides[get_current_user] = lambda: user
    return TestClient(app, raise_server_exceptions=raise_server_exceptions)


def add_document(env, project=None, *, minutes=0, status="completed", archived=False, asset=None, name="doc") -> SbomDocument:
    project = project or env.project
    failed = status == "failed"
    doc = SbomDocument(id=uuid.uuid4(), project_id=project.id, asset_id=asset.id if asset else None, file_name=f"{name}.cdx.json",
                       document_name=name, media_type="application/json", file_size=1, document_sha256=uuid.uuid4().hex * 2,
                       content=None if failed else b"x", original_format="cyclonedx", serialization="json",
                       specification_version="1.6", import_status=status, validation_status="invalid" if failed else "valid",
                       imported_at=T0 + timedelta(minutes=minutes), archived_at=T0 if archived else None)
    env.repo.documents[doc.id] = doc
    return doc


def add_component(env, doc: SbomDocument, name: str, version: str | None = None, *, purl: str | None = None,
                  group: str | None = None, ctype: str | None = "library", licenses=None, checksums=None, ref=None, **extra) -> dict:
    ordinal = sum(1 for c in env.repo.components if c["sbom_document_id"] == doc.id)
    row = {"id": uuid.uuid4(), "sbom_document_id": doc.id, "project_id": doc.project_id, "ordinal": ordinal,
           "source_reference": ref or f"{name}@{version}#{ordinal}",
           "identity_key": make_identity_key(purl=purl, component_type=ctype, group=group, name=name, version=version),
           "name": name, "version": version, "group_name": group, "component_type": ctype, "purl": purl,
           "cpe": extra.get("cpe"), "supplier": extra.get("supplier"), "publisher": None, "description": extra.get("description"),
           "licenses": licenses if licenses is not None else [{"kind": "id", "value": "MIT", "source": "declared"}],
           "checksums": checksums or [], "external_references": [], "component_metadata": {}}
    env.repo.components.append(row)
    return row


def add_dependency(env, doc, source: dict | None, target: dict | None, *, source_ref=None, target_ref=None, rel="depends_on"):
    status = {(True, True): "resolved", (True, False): "unresolved_target", (False, True): "unresolved_source",
              (False, False): "unresolved"}[(source is not None, target is not None)]
    env.repo.dependencies.append({
        "id": uuid.uuid4(), "sbom_document_id": doc.id, "project_id": doc.project_id,
        "source_component_id": source["id"] if source else None, "target_component_id": target["id"] if target else None,
        "source_reference": source_ref or source["source_reference"], "target_reference": target_ref or target["source_reference"],
        "relationship_type": rel, "resolution_status": status, "dependency_metadata": {}})


LODASH = "pkg:npm/lodash@4.17.21"


def params(env, project=None, **extra) -> dict:
    return {"project_id": str((project or env.project).id), **{k: str(v) for k, v in extra.items()}}


def key_of(row: dict) -> str:
    return row["identity_key"]


# ---------------------------------------------------------------- A. mounting

def test_inventory_routes_mount_only_with_the_module_and_are_get_only():
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": False}))
    assert router.routes == []
    app = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, get_settings().model_copy(update={"feature_sbom_enabled": True}))
    app.include_router(router)
    paths = app.openapi()["paths"]
    for path in (API, f"{API}/{{identity_key}}", f"{API}/{{identity_key}}/relationships"):
        assert set(paths[path]) == {"get"}, path


def test_the_real_application_still_exposes_no_inventory_route_by_default():
    from app.main import app as real_app

    assert not [p for p in real_app.openapi()["paths"] if p.startswith("/api/v1/sbom")]


# ---------------------------------------------------------------- B. authorisation before data access

@pytest.mark.parametrize("suffix", ["", "/" + "a" * 64, "/" + "a" * 64 + "/relationships"])
def test_platform_operators_are_refused_by_the_role_guard_before_any_project_lookup(env, suffix):
    # Same contract as the document endpoints (tests/test_sbom_api.py): 403, no tenant data.
    res = client(env, "super_admin").get(API + suffix, params=params(env))
    assert res.status_code == 403
    assert env.access.calls == [] and env.repo.calls == []


@pytest.mark.parametrize("who", ["outsider", "foreign_admin"])
@pytest.mark.parametrize("suffix", ["", "/" + "a" * 64, "/" + "a" * 64 + "/relationships"])
def test_an_invisible_project_is_404_and_no_inventory_query_runs(env, who, suffix):
    doc = add_document(env)
    add_component(env, doc, SECRET, "1.0")
    res = client(env, who).get(API + suffix, params=params(env))
    assert res.status_code == 404
    assert res.json() == {"detail": "Project not found"}
    assert env.repo.calls == []                       # nothing was read for this project
    assert env.access.calls == [(env.project.id, Need.READ)]
    assert SECRET not in res.text


@pytest.mark.parametrize("suffix", ["", "/" + "a" * 64, "/" + "a" * 64 + "/relationships"])
def test_unauthenticated_requests_are_refused_before_access_checks(env, suffix):
    for headers in ({}, {"Authorization": "Bearer not-a-token"}):
        res = client(env, None).get(API + suffix, params=params(env), headers=headers)
        assert res.status_code == 401
    assert env.access.calls == [] and env.repo.calls == []


@pytest.mark.parametrize("who", ["admin", "analyst", "viewer"])
def test_every_tenant_role_with_project_read_can_list(env, who):
    doc = add_document(env)
    add_component(env, doc, "lodash", "4.17.21", purl=LODASH)
    res = client(env, who).get(API, params=params(env))
    assert res.status_code == 200
    assert res.json()["total"] == 1
    assert env.access.calls == [(env.project.id, Need.READ)]


def test_a_component_of_another_project_is_404_not_leaked(env):
    sibling_doc = add_document(env, env.sibling)
    row = add_component(env, sibling_doc, SECRET, "1.0")
    for suffix in (f"/{key_of(row)}", f"/{key_of(row)}/relationships"):
        res = client(env, "admin").get(API + suffix, params=params(env))
        assert res.status_code == 404 and res.json() == {"detail": "Component not found"}
        assert SECRET not in res.text
    listed = client(env, "admin").get(API, params=params(env)).json()
    assert listed == {"items": [], "total": 0, "limit": 50, "offset": 0}


def test_asset_and_document_filters_must_belong_to_the_project(env):
    foreign_doc = add_document(env, env.foreign)
    sibling_doc = add_document(env, env.sibling)
    for extra in ({"asset_id": env.sibling_asset.id}, {"asset_id": uuid.uuid4()}):
        res = client(env, "admin").get(API, params=params(env, **extra))
        assert res.status_code == 404 and res.json() == {"detail": "Asset not found"}
    for doc_id in (sibling_doc.id, foreign_doc.id, uuid.uuid4()):
        res = client(env, "admin").get(API, params=params(env, document_id=doc_id))
        assert res.status_code == 404 and res.json() == {"detail": "SBOM document not found"}
    assert "list_inventory" not in env.repo.calls


# ---------------------------------------------------------------- C. request validation

@pytest.mark.parametrize("bad", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, "a" * 62 + "%2", "..%2F" + "a" * 59])
def test_invalid_identity_key_is_refused_before_any_access(env, bad):
    for suffix in (f"/{bad}", f"/{bad}/relationships"):
        res = client(env).get(API + suffix, params=params(env))
        assert res.status_code in (404, 422), (bad, res.status_code)       # 404 only when the router cannot match the path
    assert env.access.calls == [] and env.repo.calls == []


def test_search_is_capped_at_200_characters_and_blank_means_no_search(env):
    assert client(env).get(API, params=params(env, q="x" * 201)).status_code == 422
    assert env.repo.calls == []
    assert client(env).get(API, params=params(env, q="x" * 200)).status_code == 200
    assert client(env).get(API, params=params(env, q="   ")).status_code == 200
    assert env.repo.last_inventory_args["q"] is None
    client(env).get(API, params=params(env, q="  lodash "))
    assert env.repo.last_inventory_args["q"] == "lodash"


def test_file_entries_are_listed_only_on_request(env):
    """D-09: the route asks for packages only unless include_files is set; component_type=file is passed through."""
    client(env).get(API, params=params(env))
    assert env.repo.last_inventory_args["include_files"] is False
    client(env).get(API, params=params(env, include_files="true"))
    assert env.repo.last_inventory_args["include_files"] is True
    assert client(env).get(API, params=params(env, include_files="maybe")).status_code == 422


def test_the_packages_only_filter_is_applied_to_the_aggregated_entry():
    sql, binds = compiled(R.inventory_query(P, include_files=False))
    assert "HAVING (array_agg(sbom_components.component_type ORDER BY" in sql and "IS DISTINCT FROM" in sql
    assert R.FILE_COMPONENT_TYPE in binds.values()
    for kwargs in ({}, {"include_files": True}, {"include_files": False, "component_type": "file"}):
        assert "HAVING" not in compiled(R.inventory_query(P, **kwargs))[0], kwargs


def test_search_wildcards_are_literal(env):
    doc = add_document(env)
    add_component(env, doc, "100%_done", "1.0")
    add_component(env, doc, "1000-done", "1.0")
    names = lambda q: [i["name"] for i in client(env).get(API, params=params(env, q=q)).json()["items"]]   # noqa: E731
    assert names("%_") == ["100%_done"]
    assert names("0%") == ["100%_done"]
    assert names("_") == ["100%_done"]
    assert names("\\") == []


@pytest.mark.parametrize("extra", [{"sort": "version"}, {"sort": "name;drop"}, {"sort": "NAME"}, {"order": "up"},
                                   {"order": "DESC"}, {"component_type": "Library"}, {"component_type": "x" * 41},
                                   {"limit": 0}, {"limit": 201}, {"offset": -1}, {"offset": 100_001},
                                   {"asset_id": "not-a-uuid"}, {"document_id": "1"}, {"project_id": "x"}])
def test_invalid_list_parameters_are_422_and_nothing_is_read(env, extra):
    res = client(env).get(API, params={**params(env), **{k: str(v) for k, v in extra.items()}})
    assert res.status_code == 422, extra
    assert env.repo.calls == [] and env.access.calls == []


def test_project_id_is_required_everywhere(env):
    for suffix in ("", "/" + "a" * 64, "/" + "a" * 64 + "/relationships"):
        assert client(env).get(API + suffix).status_code == 422


@pytest.mark.parametrize(("sort", "order", "expected"), [("name", None, "asc"), ("documents", None, "desc"),
                                                         ("occurrences", None, "desc"), ("name", "desc", "desc"),
                                                         ("documents", "asc", "asc")])
def test_sort_and_order_reach_the_repository_from_the_allow_list(env, sort, order, expected):
    extra = {"sort": sort, **({"order": order} if order else {})}
    assert client(env).get(API, params=params(env, **extra)).status_code == 200
    assert (env.repo.last_inventory_args["sort"], env.repo.last_inventory_args["order"]) == (sort, expected)


def test_detail_and_relationship_paging_and_direction_are_validated(env):
    key = "a" * 64
    for extra in ({"limit": 0}, {"limit": 201}, {"offset": 100_001}):
        assert client(env).get(f"{API}/{key}", params=params(env, **extra)).status_code == 422
        assert client(env).get(f"{API}/{key}/relationships", params=params(env, **extra)).status_code == 422
    assert client(env).get(f"{API}/{key}/relationships", params=params(env, direction="both")).status_code == 422
    assert env.repo.calls == []


# ---------------------------------------------------------------- D. read-only

@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
@pytest.mark.parametrize("suffix", ["", "/" + "a" * 64, "/" + "a" * 64 + "/relationships"])
def test_inventory_endpoints_are_read_only(env, method, suffix):
    res = getattr(client(env, "admin"), method)(API + suffix, params=params(env))
    assert res.status_code == 405
    assert env.repo.calls == []


def test_reads_write_nothing_and_record_no_audit_event(env):
    doc = add_document(env)
    row = add_component(env, doc, "lodash", "4.17.21", purl=LODASH)
    other = add_component(env, doc, "app", "1.0")
    add_dependency(env, doc, other, row)
    c = client(env, "viewer")
    assert c.get(API, params=params(env)).status_code == 200
    assert c.get(f"{API}/{key_of(row)}", params=params(env)).status_code == 200
    assert c.get(f"{API}/{key_of(row)}/relationships", params=params(env, direction="dependents")).status_code == 200
    assert env.repo.audits == [] and env.repo.commits == 0 and env.repo.rollbacks == 0


# ---------------------------------------------------------------- E. response contract

ITEM_KEYS = {"identity_key", "name", "group_name", "version", "component_type", "purl", "document_count", "occurrence_count",
             "licenses", "licenses_truncated", "first_seen_at", "last_seen_at"}


def test_empty_inventory(env):
    add_document(env, status="failed")
    res = client(env).get(API, params=params(env))
    assert res.status_code == 200
    assert res.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


def test_list_item_schema_and_aggregation(env):
    first = add_document(env, minutes=0, asset=env.asset)
    second = add_document(env, minutes=5)
    add_component(env, first, "lodash", "4.17.21", purl=LODASH, licenses=[{"kind": "id", "value": "MIT", "source": "declared"}])
    add_component(env, second, "lodash", "4.17.21", purl=LODASH,
                  licenses=[{"kind": "id", "value": "MIT", "source": "concluded"}, {"kind": "expression", "value": "MIT OR ISC"}])
    body = client(env).get(API, params=params(env)).json()
    assert body["total"] == 1
    item = body["items"][0]
    assert set(item) == ITEM_KEYS
    assert item["document_count"] == 2 and item["occurrence_count"] == 2
    assert item["licenses"] == [{"kind": "expression", "value": "MIT OR ISC"}, {"kind": "id", "value": "MIT"}]
    assert item["licenses_truncated"] is False
    assert item["first_seen_at"].startswith("2026-11-01T10:00") and item["last_seen_at"].startswith("2026-11-01T10:05")
    assert "content" not in item and "component_metadata" not in item


def test_same_version_groups_versions_and_lookalikes_stay_separate(env):
    a, b = add_document(env, minutes=0), add_document(env, minutes=1)
    add_component(env, a, "lodash", "4.17.21", purl=LODASH)
    add_component(env, b, "Lodash", "4.17.21", purl=LODASH)                       # same purl: same entry
    add_component(env, b, "lodash", "4.17.20", purl="pkg:npm/lodash@4.17.20")      # other version: own entry
    add_component(env, b, "lodash", "1.0.0", purl="pkg:pypi/lodash@1.0.0")         # same name, other package
    add_component(env, a, "internal-lib", "2.0", purl=None)                        # no purl: type/group/name/version
    add_component(env, b, "internal-lib", "2.0", purl=None)
    add_component(env, b, "internal-lib", "2.0", purl=None, group="other-team")
    body = client(env).get(API, params=params(env, limit=200)).json()
    # 4.17.21 (2 documents), 4.17.20, the PyPI lookalike, internal-lib 2.0 (2 documents), other-team's internal-lib 2.0
    assert body["total"] == 5
    by = {(i["purl"], i["group_name"], i["version"]): i for i in body["items"]}
    assert by[(LODASH, None, "4.17.21")]["document_count"] == 2
    assert by[(LODASH, None, "4.17.21")]["name"] == "Lodash"                     # display values: most recent occurrence
    assert by[(None, None, "2.0")]["document_count"] == 2
    assert by[(None, "other-team", "2.0")]["document_count"] == 1


def test_archived_failed_and_other_project_documents_do_not_contribute(env):
    live = add_document(env)
    add_component(env, live, "kept", "1.0")
    add_component(env, add_document(env, archived=True), "archived-only", "1.0")
    add_component(env, add_document(env, archived=True), "kept", "1.0")
    add_component(env, add_document(env, env.sibling), "sibling-only", "1.0")
    add_document(env, status="failed")
    body = client(env).get(API, params=params(env)).json()
    assert [(i["name"], i["document_count"]) for i in body["items"]] == [("kept", 1)]


def test_filters_select_entries_but_counts_cover_the_whole_project(env):
    with_asset = add_document(env, asset=env.asset)
    other = add_document(env, minutes=1)
    add_component(env, with_asset, "shared", "1.0")
    add_component(env, other, "shared", "1.0")
    add_component(env, other, "only-other", "1.0", ctype="framework")
    by_asset = client(env).get(API, params=params(env, asset_id=env.asset.id)).json()["items"]
    assert [(i["name"], i["document_count"]) for i in by_asset] == [("shared", 2)]
    by_doc = client(env).get(API, params=params(env, document_id=other.id)).json()["items"]
    assert [i["name"] for i in by_doc] == ["only-other", "shared"]
    by_type = client(env).get(API, params=params(env, component_type="framework")).json()["items"]
    assert [i["name"] for i in by_type] == ["only-other"]


def test_pagination_metadata_and_stable_order(env):
    doc = add_document(env)
    for n in range(7):
        add_component(env, doc, f"pkg-{n}", "1.0")
    c = client(env)
    pages = [c.get(API, params=params(env, limit=3, offset=o)).json() for o in (0, 3, 6)]
    assert [p["total"] for p in pages] == [7, 7, 7]
    assert [(p["limit"], p["offset"]) for p in pages] == [(3, 0), (3, 3), (3, 6)]
    names = [i["name"] for p in pages for i in p["items"]]
    assert names == sorted(names) and len(set(names)) == 7


def test_licences_are_capped_on_the_list(env):
    doc = add_document(env)
    add_component(env, doc, "many", "1.0", licenses=[{"kind": "id", "value": f"LIC-{n:02d}"} for n in range(15)])
    item = client(env).get(API, params=params(env)).json()["items"][0]
    assert len(item["licenses"]) == R.MAX_INVENTORY_LICENSES and item["licenses_truncated"] is True


def test_detail_shows_metadata_versions_and_occurrences(env):
    old = add_document(env, minutes=0, asset=env.asset, name="storefront-old")
    new = add_document(env, minutes=10, name="storefront-new")
    env.repo.asset_names = {env.asset.id: "Storefront"}
    a = add_component(env, old, "lodash", "4.17.21", purl=LODASH, cpe="cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*",
                      checksums=[{"algorithm": "SHA-256", "value": "ab" * 32}])
    add_component(env, new, "lodash", "4.17.21", purl=LODASH, checksums=[{"algorithm": "SHA-256", "value": "ab" * 32}])
    add_component(env, new, "lodash", "4.17.20", purl="pkg:npm/lodash@4.17.20")
    add_component(env, new, "lodash", "1.0.0", purl="pkg:pypi/lodash@1.0.0")      # another package: not a version
    res = client(env).get(f"{API}/{key_of(a)}", params=params(env))
    assert res.status_code == 200
    body = res.json()
    assert set(body) == ITEM_KEYS | {"cpe", "supplier", "publisher", "description", "checksums", "checksums_truncated",
                                     "other_versions", "other_versions_truncated", "occurrences"}
    assert body["document_count"] == 2 and body["purl"] == LODASH
    assert body["checksums"] == [{"algorithm": "SHA-256", "value": "ab" * 32}]
    assert [v["version"] for v in body["other_versions"]] == ["4.17.20"]
    occ = body["occurrences"]
    assert (occ["total"], occ["limit"], occ["offset"]) == (2, 50, 0)
    assert [o["document_name"] for o in occ["items"]] == ["storefront-new", "storefront-old"]     # newest import first
    assert occ["items"][1]["asset_id"] == str(env.asset.id) and occ["items"][1]["asset_name"] == "Storefront"
    assert occ["items"][1]["component_id"] == str(a["id"]) and occ["items"][1]["sbom_document_id"] == str(old.id)
    assert occ["items"][1]["cpe"].startswith("cpe:2.3:a:lodash")


def test_detail_other_versions_without_purl_match_type_group_and_name_only(env):
    doc = add_document(env)
    one = add_component(env, doc, "internal-lib", "1.0")
    add_component(env, doc, "internal-lib", "2.0")
    add_component(env, doc, "internal-lib", "3.0", group="other-team")
    add_component(env, doc, "internal-lib", "4.0", purl="pkg:generic/internal-lib@4.0")
    body = client(env).get(f"{API}/{key_of(one)}", params=params(env)).json()
    assert [v["version"] for v in body["other_versions"]] == ["2.0"]


def test_detail_occurrence_paging_and_unknown_component(env):
    docs = [add_document(env, minutes=n) for n in range(3)]
    rows = [add_component(env, d, "lodash", "4.17.21", purl=LODASH) for d in docs]
    body = client(env).get(f"{API}/{key_of(rows[0])}", params=params(env, limit=2, offset=2)).json()
    assert body["occurrences"]["total"] == 3 and len(body["occurrences"]["items"]) == 1
    res = client(env).get(f"{API}/{'b' * 64}", params=params(env))
    assert res.status_code == 404 and res.json() == {"detail": "Component not found"}
    assert env.repo.calls[-1] == "component_detail"               # no further call after the 404


def test_relationships_are_deduplicated_across_documents_and_keep_unresolved_references(env):
    first, second = add_document(env, minutes=0), add_document(env, minutes=1)
    app1, lib1 = add_component(env, first, "app", "1.0"), add_component(env, first, "lodash", "4.17.21", purl=LODASH)
    app2, lib2 = add_component(env, second, "app", "1.0"), add_component(env, second, "lodash", "4.17.21", purl=LODASH)
    add_dependency(env, first, app1, lib1)
    add_dependency(env, second, app2, lib2)
    add_dependency(env, second, app2, None, target_ref="pkg:npm/ghost@1")             # unresolved target
    body = client(env).get(f"{API}/{key_of(app1)}/relationships", params=params(env)).json()
    assert body["direction"] == "dependencies" and body["total"] == 2
    resolved, unresolved = body["items"]
    assert resolved["related_identity_key"] == key_of(lib1) and resolved["document_count"] == 2
    assert resolved["resolution"] == "resolved" and resolved["related_purl"] == LODASH
    assert unresolved == {"relationship_type": "depends_on", "resolution": "unresolved", "related_identity_key": None,
                          "related_reference": "pkg:npm/ghost@1", "related_name": None, "related_version": None,
                          "related_group_name": None, "related_component_type": None, "related_purl": None, "document_count": 1}
    dependents = client(env).get(f"{API}/{key_of(lib1)}/relationships", params=params(env, direction="dependents")).json()
    assert [(r["related_name"], r["document_count"]) for r in dependents["items"]] == [("app", 2)]


def test_relationships_of_an_unknown_component_are_404(env):
    res = client(env).get(f"{API}/{'c' * 64}/relationships", params=params(env))
    assert res.status_code == 404 and res.json() == {"detail": "Component not found"}
    assert env.repo.calls == ["list_component_relationships"]


def test_a_repository_failure_is_a_plain_500_without_details(env, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(env.repo, "list_inventory", boom)
    res = client(env, raise_server_exceptions=False).get(API, params=params(env))
    assert res.status_code == 500
    assert SECRET not in res.text


# ---------------------------------------------------------------- F. identity model (real normalisation code)

def test_identity_key_semantics_for_the_inventory():
    k = make_identity_key
    assert k(purl=LODASH, component_type="library", group=None, name="lodash", version="4.17.21") == \
           k(purl=LODASH, component_type="framework", group="x", name="Lodash", version="other")      # purl decides
    assert k(purl=LODASH, component_type=None, group=None, name="lodash", version=None) != \
           k(purl="pkg:npm/lodash@4.17.20", component_type=None, group=None, name="lodash", version=None)
    assert k(purl="pkg:npm/lodash@1", component_type=None, group=None, name="lodash", version="1") != \
           k(purl="pkg:pypi/lodash@1", component_type=None, group=None, name="lodash", version="1")
    assert k(purl=None, component_type="library", group=None, name="a", version="1") != \
           k(purl=None, component_type="library", group=None, name="a", version="2")
    assert k(purl=None, component_type="library", group="g", name="a", version="1") != \
           k(purl=None, component_type="library", group=None, name="a", version="1")


@pytest.mark.parametrize(("purl", "expected"), [
    ("pkg:npm/lodash@4.17.21", "pkg:npm/lodash"),
    ("pkg:npm/%40angular/core@17.0.1", "pkg:npm/%40angular/core"),
    ("pkg:npm/@angular/core@17.0.1", "pkg:npm/@angular/core"),            # unencoded scope is not a version
    ("pkg:npm/@angular/core", "pkg:npm/@angular/core"),
    ("pkg:maven/org.apache/commons@1.2?type=jar#sub/dir", "pkg:maven/org.apache/commons?type=jar#sub/dir"),
    ("pkg:generic/tool?url=https://x.example/a@b", "pkg:generic/tool?url=https://x.example/a@b"),   # "@" in qualifiers
    ("pkg:golang/github.com/x/y@v1.2.3", "pkg:golang/github.com/x/y"),
])
def test_purl_without_version(purl, expected):
    assert R.purl_without_version(purl) == expected


# ---------------------------------------------------------------- G. compiled SQL (PostgreSQL dialect)

P = uuid.UUID("11111111-1111-4111-8111-111111111111")
KEY = "d" * 64
BASIS_PURL = {"purl": LODASH, "name": "lodash", "group_name": None, "component_type": "library"}
BASIS_FIELDS = {"purl": None, "name": "a", "group_name": None, "component_type": "library"}


def compiled(stmt) -> tuple[str, dict[str, Any]]:
    c = stmt.compile(dialect=postgresql.dialect())
    return str(c), dict(c.params)


def all_statements() -> dict[str, Any]:
    filters = dict(q="x", component_type="library", asset_id=uuid.uuid4(), document_id=uuid.uuid4())
    return {
        "list_page": R.inventory_page_statement(P, **filters, sort="name", order="asc", limit=50, offset=0),
        "list_page_unfiltered": R.inventory_page_statement(P, q=None, component_type=None, asset_id=None, document_id=None,
                                                           sort="documents", order="desc", limit=50, offset=0),
        "list_page_packages_only": R.inventory_page_statement(P, q="x", component_type=None, asset_id=None, document_id=None,
                                                              sort="name", order="asc", limit=50, offset=0, include_files=False),
        "inventory": R.inventory_query(P, **filters),
        "detail_basis": R.identity_basis_query(P, KEY),
        "detail_purl": R.component_detail_statement(P, KEY, BASIS_PURL, limit=50, offset=0),
        "detail_fields": R.component_detail_statement(P, KEY, BASIS_FIELDS, limit=50, offset=0),
        "occurrences": R.occurrences_query(P, KEY),
        "versions_purl": R.other_versions_query(P, {"identity_key": KEY, **BASIS_PURL}),
        "versions_fields": R.other_versions_query(P, {"identity_key": KEY, **BASIS_FIELDS}),
        "relationships_page": R.relationships_page_statement(P, KEY, "dependencies", limit=50, offset=0),
        "dependents_page": R.relationships_page_statement(P, KEY, "dependents", limit=50, offset=0),
    }


@pytest.mark.parametrize("name", list(all_statements()))
def test_every_statement_is_project_scoped_and_counts_only_active_documents(name):
    sql, binds = compiled(all_statements()[name])
    assert "archived_at IS NULL" in sql
    status_params = [k for k in binds if k.startswith("import_status")]
    assert status_params and all(binds[k] == "completed" for k in status_params)
    assert sql.count("import_status = %(") == len(status_params)
    assert ".project_id = %(" in sql
    project_params = [k for k, v in binds.items() if k.startswith("project_id")]
    assert project_params and all(binds[k] == P for k in project_params)
    # every sbom table reference in the statement carries its own project condition
    assert sql.count("project_id = %(project_id") == len(project_params)
    assert str(P) not in sql                                         # bound, never inlined
    for statement in ("INSERT", "UPDATE ", "DELETE", "FOR UPDATE", "SET TRANSACTION", "COMMIT"):
        assert statement not in sql


def test_relationship_statements_scope_both_ends_and_the_dependency_rows():
    for direction, own_col, other_col in (("dependencies", "source", "target"), ("dependents", "target", "source")):
        sql, binds = compiled(R.relationships_query(P, KEY, direction))
        assert f"own.id = sbom_dependencies.{own_col}_component_id AND own.project_id = %(" in sql
        assert f"LEFT OUTER JOIN sbom_components AS other ON other.id = sbom_dependencies.{other_col}_component_id AND other.project_id" in sql
        assert "sbom_dependencies.project_id = %(" in sql
        assert sql.count(f"CASE WHEN (other.id IS NULL) THEN sbom_dependencies.{other_col}_reference END") == 2   # SELECT and GROUP BY
        assert sum(1 for k in binds if k.startswith("project_id")) == 4


# --- Fix 1: one statement per response

def test_the_list_total_page_and_licences_come_from_one_statement():
    sql, _ = compiled(all_statements()["list_page"])
    assert sql.startswith("WITH inventory AS")
    # the inventory is aggregated once (read twice: total and page); the second GROUP BY selects the filters' matching keys
    assert sql.count("GROUP BY sbom_components.identity_key") == 2
    unfiltered, _ = compiled(all_statements()["list_page_unfiltered"])
    assert unfiltered.count("GROUP BY sbom_components.identity_key") == 1
    assert "SELECT total.total, page.identity_key" in sql
    assert "FROM (SELECT count(*) AS total \nFROM inventory) AS total LEFT OUTER JOIN" in sql
    assert "LEFT OUTER JOIN LATERAL (SELECT jsonb_agg(DISTINCT lic_e.value ORDER BY lic_e.value) AS licenses" in sql
    assert "lic_c.identity_key = page.identity_key" in sql                     # all occurrences of each page entry
    assert sql.rstrip().endswith("ORDER BY lower(page.name) ASC, page.version ASC NULLS LAST, page.identity_key ASC")


def test_the_detail_parts_come_from_one_statement():
    sql, _ = compiled(all_statements()["detail_purl"])
    assert sql.startswith("SELECT entry.identity_key")
    for part in ("AS all_licenses", "AS all_checksums", "AS occurrence_rows", "AS version_rows",
                 "jsonb_agg(to_jsonb(occ) ORDER BY occ.imported_at DESC, occ.sbom_document_id, occ.ordinal)",
                 "jsonb_agg(to_jsonb(ver) ORDER BY ver.last_seen_at DESC, ver.identity_key)",
                 "lic_c.identity_key = entry.identity_key", "chk_c.identity_key = entry.identity_key"):
        assert part in sql, part
    assert "->>" not in sql


def test_relationship_existence_total_and_page_come_from_one_statement():
    sql, _ = compiled(all_statements()["dependents_page"])
    assert sql.startswith("WITH relationships AS")
    assert "SELECT head.present, head.total, page.relationship_type" in sql
    assert "SELECT EXISTS (SELECT sbom_components.id" in sql
    assert "(SELECT count(*) AS count_1 \nFROM relationships) AS total" in sql


# --- Fix 3 (optimised): all filters select the matching keys in ONE scan, fed to the aggregation as ONE array

def test_filters_select_keys_in_one_scan_and_feed_one_array_to_the_aggregation():
    sql, binds = compiled(R.inventory_query(P, q="x", component_type="library", asset_id=uuid.uuid4(), document_id=uuid.uuid4()))
    assert "IN (SELECT" not in sql                                                 # no per-filter semi-joins any more
    assert sql.count("sbom_components.identity_key = ANY (CAST((SELECT array_agg(matching_keys.identity_key)") == 1
    assert sql.count(") AS VARCHAR[]))") == 1
    keys = sql.split("FROM (SELECT sbom_components.identity_key AS identity_key", 1)[1]
    # one scan: rows matching ANY filter, grouped by key; HAVING requires EACH filter via some occurrence
    assert "OR sbom_components.component_type = %(" in keys and "OR sbom_documents.asset_id = %(" in keys
    assert "OR sbom_components.sbom_document_id = %(" in keys
    assert keys.count("GROUP BY sbom_components.identity_key \nHAVING") == 1
    assert keys.count("bool_or(") == 4
    assert sql.count("ESCAPE '\\'") == 6                                         # the search in WHERE and in bool_or
    assert sum(1 for k in binds if k.startswith("name_")) == 1                     # one bound search value, reused
    # the aggregation itself is unfiltered beyond project + active documents: counts stay project-wide
    outer = sql.split(" AND sbom_components.identity_key = ANY (", 1)[0]
    assert "count(DISTINCT sbom_components.sbom_document_id) AS document_count" in outer
    assert "ILIKE" not in outer and "component_type = %(" not in outer and "asset_id = %(" not in outer
    assert sql.rstrip().endswith(") AS VARCHAR[])) GROUP BY sbom_components.identity_key")


@pytest.mark.parametrize(("filters", "arrays", "having"), [
    ({}, 0, False), ({"q": "x"}, 1, False), ({"document_id": uuid.UUID(int=3)}, 1, False),
    ({"asset_id": uuid.UUID(int=2), "q": "x"}, 1, True), ({"component_type": "library", "asset_id": uuid.UUID(int=2)}, 1, True),
])
def test_filter_shapes(filters, arrays, having):
    sql, _ = compiled(R.inventory_query(P, **filters))
    assert sql.count("= ANY (CAST((SELECT array_agg(") == arrays
    assert ("HAVING" in sql) is having
    assert "IN (SELECT" not in sql


def test_user_input_never_reaches_the_sql_text():
    hostile = "x' OR 1=1; DROP TABLE sbom_components; --"
    sql, binds = compiled(R.inventory_query(P, q=hostile, component_type="library"))
    assert hostile not in sql and "DROP TABLE" not in sql
    assert binds["name_1"] == binds["group_name_1"] == binds["purl_1"] == "%" + R.escape_like(hostile) + "%"
    sql, binds = compiled(R.other_versions_query(P, {"identity_key": KEY, "purl": "pkg:npm/x'; --@1", "name": "x"}))
    assert "pkg:npm/x'" not in sql and binds["regexp_replace_3"] == "pkg:npm/x'; --"


@pytest.mark.parametrize(("raw", "escaped"), [("50%", "50\\%"), ("a_b", "a\\_b"), ("back\\slash", "back\\\\slash"),
                                              ("\\%_", "\\\\\\%\\_"), ("plain", "plain"), ("", "")])
def test_escape_like(raw, escaped):
    assert R.escape_like(raw) == escaped


def test_sort_allow_list_is_enforced_in_the_repository_too():
    g = R.inventory_query(P).subquery("inventory")
    for sort, order in (("version", "asc"), ("name", "up"), ("identity_key; DROP", "asc")):
        with pytest.raises(ValueError):
            R.inventory_order(g, sort, order)
    sql, _ = compiled(select(g).order_by(*R.inventory_order(g, "documents", "desc")))
    assert sql.rstrip().endswith("ORDER BY inventory.document_count DESC, lower(inventory.name) ASC, inventory.identity_key ASC")
    sql, _ = compiled(select(g).order_by(*R.inventory_order(g, "name", "asc")))
    assert "ORDER BY lower(inventory.name) ASC, inventory.version ASC NULLS LAST, inventory.identity_key ASC" in sql
    assert set(R.INVENTORY_SORTS) == set(R.DEFAULT_ORDER) == {"name", "documents", "occurrences"}


# --- Fix 2: the purl prefilter

def test_other_versions_prefilter_runs_before_the_exact_check():
    sql, binds = compiled(R.other_versions_query(P, {"identity_key": KEY, "purl": "pkg:npm/%40angular/core@17.0.1", "name": "core"}))
    like_at, regex_at = sql.index("sbom_components.purl LIKE %("), sql.index("regexp_replace(sbom_components.purl")
    assert like_at < regex_at                                         # cheap condition first, exact one retained
    assert "(sbom_components.purl LIKE %(purl_1)s::VARCHAR ESCAPE '\\' OR sbom_components.purl = %(purl_2)s::VARCHAR)" in sql
    assert binds["purl_1"] == "pkg:npm/\\%40angular/core@%" and binds["purl_2"] == "pkg:npm/%40angular/core"
    assert binds["regexp_replace_1"] == R.PURL_VERSION_PATTERN and binds["regexp_replace_3"] == "pkg:npm/%40angular/core"
    assert "sbom_components.identity_key != %(" in sql and binds["param_1"] == R.MAX_OTHER_VERSIONS + 1
    sql, _ = compiled(R.other_versions_query(P, {"identity_key": KEY, **BASIS_FIELDS}))
    assert "sbom_components.purl IS NULL" in sql and "regexp_replace" not in sql and "LIKE" not in sql
    assert "sbom_components.group_name IS NOT DISTINCT FROM" in sql and "sbom_components.component_type IS NOT DISTINCT FROM" in sql


def _like(pattern: str, value: str) -> bool:
    """SQL LIKE with backslash escape, case-sensitive (PostgreSQL semantics)."""
    out, i = "", 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            out += re.escape(pattern[i + 1])
            i += 2
            continue
        out += ".*" if ch == "%" else "." if ch == "_" else re.escape(ch)
        i += 1
    return re.fullmatch(out, value, re.DOTALL) is not None


PREFILTER_CASES = [
    # (entry purl, [same package: other versions or versionless], [must not match])
    ("pkg:npm/lodash@4.17.21", ["pkg:npm/lodash@4.17.20", "pkg:npm/lodash"],
     ["pkg:npm/lodash-es@4.17.21", "pkg:pypi/lodash@4.17.21", "pkg:npm/%40scope/lodash@1", "pkg:npm/lodash@1?x=1", "pkg:npm/lodashx@1"]),
    ("pkg:npm/%40angular/core@17.0.1", ["pkg:npm/%40angular/core@16.2.0", "pkg:npm/%40angular/core"],
     ["pkg:npm/%40angular/core-extra@1", "pkg:npm/X40angular/core@1", "pkg:npm/abc%40angular/core@1", "pkg:npm/@angular/core@16"]),
    ("pkg:npm/@angular/core@17.0.1", ["pkg:npm/@angular/core@16.2.0", "pkg:npm/@angular/core"],
     ["pkg:npm/@angular/core-x@1", "pkg:npm/@angular/common@17.0.1", "pkg:npm/%40angular/core@16"]),
    ("pkg:maven/org.apache/commons@1.2?type=jar#sub/dir", ["pkg:maven/org.apache/commons@1.3?type=jar#sub/dir",
                                                           "pkg:maven/org.apache/commons?type=jar#sub/dir"],
     ["pkg:maven/org.apache/commons@1.3?type=pom#sub/dir", "pkg:maven/org.apache/commons@1.3", "pkg:maven/org.apache/commons-io@1.3?type=jar#sub/dir"]),
    ("pkg:generic/tool?url=https://x.example/a@b", ["pkg:generic/tool@2.0?url=https://x.example/a@b"],
     ["pkg:generic/tool-x@2.0?url=https://x.example/a@b", "pkg:generic/tool@2.0?url=https://x.example/other@b", "pkg:generic/tool@2.0"]),
    ("pkg:docker/library/nginx@sha256:244fd47e07d1004f0aed9c", ["pkg:docker/library/nginx@sha256:aaaa", "pkg:docker/library/nginx@1.25"],
     ["pkg:docker/library/nginx-unprivileged@1.25", "pkg:docker/library/nginxx@1"]),
    ("pkg:golang/github.com/x/y@v1.2.3", ["pkg:golang/github.com/x/y@v1.3.0"],
     ["pkg:golang/github.com/x/y/v2@v2.0.0", "pkg:golang/github.com/x/yz@v1.0.0"]),
    ("pkg:pypi/my_pkg@1.0", ["pkg:pypi/my_pkg@2.0"], ["pkg:pypi/myXpkg@2.0", "pkg:pypi/my-pkg@2.0"]),
    ("pkg:npm/no-version", ["pkg:npm/no-version@1.0.0"], ["pkg:npm/no-version-2@1.0.0"]),
]


@pytest.mark.parametrize(("entry", "same", "different"), PREFILTER_CASES)
def test_purl_prefilter_never_loses_a_match_and_the_exact_check_still_decides(entry, same, different):
    versionless = R.purl_without_version(entry)
    prefix = R.purl_version_prefix(versionless)

    def prefilter(candidate):
        return _like(prefix, candidate) or candidate == versionless

    def exact(candidate):
        return R.purl_without_version(candidate) == versionless

    for candidate in same:
        assert exact(candidate), candidate
        assert prefilter(candidate), f"prefilter would lose {candidate}"        # no false negatives
    for candidate in different:
        assert not (prefilter(candidate) and exact(candidate)), candidate       # never presented as a version


def test_purl_prefilter_rejects_lookalikes_by_itself():
    assert R.purl_version_prefix("pkg:npm/%40angular/core") == "pkg:npm/\\%40angular/core@%"
    assert R.purl_version_prefix("pkg:pypi/my_pkg") == "pkg:pypi/my\\_pkg@%"
    assert R.purl_version_prefix("pkg:maven/org.apache/commons?type=jar#sub/dir") == "pkg:maven/org.apache/commons@%"
    for prefix, candidate in (("pkg:npm/\\%40angular/core@%", "pkg:npm/X40angular/core@1"),   # escaped % is literal
                              ("pkg:pypi/my\\_pkg@%", "pkg:pypi/myXpkg@1"),                    # escaped _ is literal
                              ("pkg:npm/lodash@%", "pkg:npm/lodash-es@1"),
                              ("pkg:docker/library/nginx@%", "pkg:docker/library/nginx-unprivileged@1")):
        assert not _like(prefix, candidate), (prefix, candidate)


# ---------------------------------------------------------------- H. SqlAlchemySbomRepository against a recording session

class _Mappings:
    def __init__(self, rows: list[dict]) -> None:
        self.rows = rows

    def first(self):
        return self.rows[0] if self.rows else None

    def __iter__(self):
        return iter(self.rows)


class _Result:
    """Like a SQLAlchemy Result: `.mappings()` yields dicts, plain iteration yields tuples."""

    def __init__(self, rows: list[dict]) -> None:
        self.rows = rows

    def mappings(self):
        return _Mappings(self.rows)

    def __iter__(self):
        return iter([tuple(r.values()) for r in self.rows])


class RecordingSession:
    """Answers statements from a queue and records them; nothing reaches a database."""

    def __init__(self, answers: list[Any]) -> None:
        self.answers = list(answers)
        self.statements: list[str] = []

    def _next(self, stmt):
        self.statements.append(str(stmt.compile(dialect=postgresql.dialect())))
        return self.answers.pop(0)

    def scalar(self, stmt):
        return self._next(stmt)

    def execute(self, stmt):
        return _Result(self._next(stmt))


def _entry_row(key: str, **over) -> dict:
    return {"identity_key": key, "name": "lodash", "group_name": None, "version": "4.17.21", "component_type": "library",
            "purl": LODASH, "document_count": 1, "occurrence_count": 1, "first_seen_at": T0, "last_seen_at": T0, **over}


def _list(session, **over):
    args = dict(q=None, component_type=None, asset_id=None, document_id=None, sort="name", order="asc", limit=50, offset=0)
    return R.SqlAlchemySbomRepository(session).list_inventory(P, **{**args, **over})


def test_list_inventory_is_one_statement_whatever_the_page_size():
    keys = [f"{n:064x}" for n in range(50)]
    session = RecordingSession([[{"total": 73, **_entry_row(k), "licenses": [{"kind": "id", "value": "MIT", "source": "declared"}]}
                                 for k in keys]])
    rows, total = _list(session)
    assert total == 73 and len(rows) == 50 and len(session.statements) == 1      # total, page and licences together
    assert all(r["licenses"] == [{"kind": "id", "value": "MIT"}] and "total" not in r for r in rows)
    assert session.statements[0].startswith("WITH inventory AS")


def test_an_empty_page_still_reports_the_total_from_the_same_statement():
    empty = {"total": 12, **{k: None for k in _entry_row("x")}, "licenses": None}
    session = RecordingSession([[empty]])
    assert _list(session, offset=500) == ([], 12)
    assert len(session.statements) == 1
    assert _list(RecordingSession([[{**empty, "total": 0}]])) == ([], 0)


def test_component_detail_is_the_identity_basis_plus_one_statement():
    detail = {**_entry_row(KEY, occurrence_count=3), "cpe": None, "supplier": None, "publisher": None, "description": None,
              "all_licenses": [{"kind": "id", "value": f"L{n}"} for n in range(60)],
              "all_checksums": [{"algorithm": "SHA-256", "value": f"{n}"} for n in range(25)],
              "occurrence_rows": [{"component_id": "c"}, {"component_id": "d"}],
              "version_rows": [{"identity_key": f"{n:064x}"} for n in range(R.MAX_OTHER_VERSIONS + 1)]}
    session = RecordingSession([[BASIS_PURL], [detail]])
    entry = R.SqlAlchemySbomRepository(session).component_detail(P, KEY, limit=2, offset=0)
    assert len(session.statements) == 2
    assert entry["occurrences"] == {"items": [{"component_id": "c"}, {"component_id": "d"}], "total": 3, "limit": 2, "offset": 0}
    assert len(entry["licenses"]) == R.MAX_DETAIL_LICENSES and entry["licenses_truncated"] is True
    assert len(entry["checksums"]) == R.MAX_DETAIL_CHECKSUMS and entry["checksums_truncated"] is True
    assert len(entry["other_versions"]) == R.MAX_OTHER_VERSIONS and entry["other_versions_truncated"] is True
    assert not {"all_licenses", "all_checksums", "occurrence_rows", "version_rows"} & set(entry)
    assert "regexp_replace" in session.statements[1] and "LIMIT %(param_1)s" in session.statements[0]


def test_component_detail_of_an_unknown_entry_issues_one_statement():
    session = RecordingSession([[]])
    assert R.SqlAlchemySbomRepository(session).component_detail(P, KEY, limit=50, offset=0) is None
    assert len(session.statements) == 1


def test_relationships_are_one_statement_and_none_when_the_entry_is_missing():
    session = RecordingSession([[{"present": False, "total": 0, "relationship_type": None}]])
    assert R.SqlAlchemySbomRepository(session).list_component_relationships(P, KEY, direction="dependents", limit=50, offset=0) is None
    assert len(session.statements) == 1
    base = {"related_reference": "r", "related_name": None, "related_version": None, "related_group_name": None,
            "related_component_type": None, "related_purl": None, "document_count": 1}
    session = RecordingSession([[{"present": True, "total": 2, "relationship_type": "depends_on", "related_identity_key": KEY,
                                  "unresolved_reference": None, **base},
                                 {"present": True, "total": 2, "relationship_type": "depends_on", "related_identity_key": None,
                                  "unresolved_reference": "r", **base}]])
    rows, total = R.SqlAlchemySbomRepository(session).list_component_relationships(P, KEY, direction="dependents", limit=50, offset=0)
    assert total == 2 and [r["resolution"] for r in rows] == ["resolved", "unresolved"] and len(session.statements) == 1
    assert not {"present", "total", "unresolved_reference"} & set(rows[0])
    session = RecordingSession([[{"present": True, "total": 0, "relationship_type": None}]])
    assert R.SqlAlchemySbomRepository(session).list_component_relationships(P, KEY, direction="dependencies", limit=50, offset=0) == ([], 0)


# ---------------------------------------------------------------- I. remediation semantics through the routes

def test_a_search_matching_one_occurrence_keeps_project_wide_counts_dates_and_licences(env):
    docs = [add_document(env, minutes=n) for n in range(5)]
    for n, doc in enumerate(docs):
        add_component(env, doc, "special-build" if n == 2 else "lodash", "4.17.21", purl=LODASH,
                      licenses=[{"kind": "id", "value": f"LIC-{n}"}], checksums=[{"algorithm": "SHA-256", "value": f"{n:02d}" * 32}])
    add_component(env, docs[0], "unrelated", "1.0")
    items = client(env).get(API, params=params(env, q="special")).json()["items"]
    assert len(items) == 1
    item = items[0]
    assert (item["document_count"], item["occurrence_count"]) == (5, 5)
    assert item["first_seen_at"].startswith("2026-11-01T10:00") and item["last_seen_at"].startswith("2026-11-01T10:04")
    assert sorted(x["value"] for x in item["licenses"]) == [f"LIC-{n}" for n in range(5)]
    detail = client(env).get(f"{API}/{item['identity_key']}", params=params(env)).json()
    assert detail["occurrences"]["total"] == 5 and len(detail["checksums"]) == 5


def test_combined_filters_may_be_satisfied_by_different_occurrences(env):
    in_asset = add_document(env, minutes=0, asset=env.asset)
    elsewhere = add_document(env, minutes=1)
    add_component(env, in_asset, "plain-name", "1.0", purl="pkg:npm/shared@1.0")
    add_component(env, elsewhere, "searchable-name", "1.0", purl="pkg:npm/shared@1.0", ctype="framework")
    both = client(env).get(API, params=params(env, q="searchable", asset_id=env.asset.id)).json()["items"]
    assert [(i["purl"], i["document_count"]) for i in both] == [("pkg:npm/shared@1.0", 2)]
    assert client(env).get(API, params=params(env, q="searchable", document_id=in_asset.id)).json()["total"] == 1
    assert client(env).get(API, params=params(env, q="nothing", asset_id=env.asset.id)).json()["total"] == 0


def test_other_versions_through_the_route_cover_scopes_qualifiers_and_digests(env):
    doc = add_document(env)
    rows = {p: add_component(env, doc, p.split("/")[-1].split("@")[0], None, purl=p) for p in (
        "pkg:npm/%40angular/core@17.0.1", "pkg:npm/%40angular/core@16.2.0", "pkg:npm/%40angular/core-extra@1.0.0",
        "pkg:npm/@angular/core@15.0.0",
        "pkg:docker/library/nginx@sha256:aaaa", "pkg:docker/library/nginx@sha256:bbbb", "pkg:docker/library/nginx-unprivileged@1",
        "pkg:maven/org.apache/commons@1.2?type=jar", "pkg:maven/org.apache/commons@1.3?type=jar", "pkg:maven/org.apache/commons@1.3?type=pom")}

    def versions(purl):
        body = client(env).get(f"{API}/{rows[purl]['identity_key']}", params=params(env)).json()
        return sorted(v["purl"] for v in body["other_versions"])

    assert versions("pkg:npm/%40angular/core@17.0.1") == ["pkg:npm/%40angular/core@16.2.0"]
    assert versions("pkg:npm/@angular/core@15.0.0") == []
    assert versions("pkg:docker/library/nginx@sha256:aaaa") == ["pkg:docker/library/nginx@sha256:bbbb"]
    assert versions("pkg:maven/org.apache/commons@1.2?type=jar") == ["pkg:maven/org.apache/commons@1.3?type=jar"]
