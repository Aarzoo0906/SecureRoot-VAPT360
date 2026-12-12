"""Optional feature modules (Phase 1, checkpoint 1): registry, SBOM flag,
conditional mounting, discovery endpoint and OpenAPI compatibility.

The application under test (`app.main.app`) is built with the default
settings, where every module is disabled. "Enabled" behaviour is tested on
separate FastAPI apps built here, so no global state is changed.
"""
from __future__ import annotations

import json

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.main import app
from app.modules import (
    DuplicateModule,
    FeatureModule,
    ModuleRegistry,
    UnknownModule,
    build_default_registry,
    mount_enabled_modules,
    registry,
)
from app.modules.sbom.module import MODULE as SBOM

SBOM_INFO = {
    "key": "sbom",
    "name": "SBOM Management",
    "description": "Software Bill of Materials management and ingestion",
    "version": "0.1.0",          # pre-release (checkpoint 2)
}


def _settings(**update) -> Settings:
    return get_settings().model_copy(update=update)


def _module(key: str, *, enabled: bool, routers: tuple[APIRouter, ...] = ()) -> FeatureModule:
    return FeatureModule(key=key, name=f"{key} module", description=f"{key} description", version="0.1.0",
                         is_enabled=lambda _s: enabled, routers=routers)


def _paths(application: FastAPI) -> set[str]:
    return set(application.openapi()["paths"])


def _api_app(settings: Settings, modules: ModuleRegistry | None = None) -> FastAPI:
    """A fresh app whose /api/v1 router contains only what mounting adds."""
    application = FastAPI()
    router = APIRouter(prefix="/api/v1")
    mount_enabled_modules(router, settings, modules)
    application.include_router(router)
    return application


# ---------------------------------------------------------------- registry

def test_registry_registers_and_looks_up_explicitly():
    reg = ModuleRegistry()
    module = _module("alpha", enabled=True)
    assert reg.register(module) is module
    assert reg.get("alpha") is module
    assert "alpha" in reg and "beta" not in reg and len(reg) == 1


def test_registry_refuses_duplicates_and_unknown_keys():
    reg = ModuleRegistry()
    reg.register(_module("alpha", enabled=True))
    with pytest.raises(DuplicateModule):
        reg.register(_module("alpha", enabled=False))
    with pytest.raises(UnknownModule):
        reg.get("beta")
    with pytest.raises(TypeError):
        reg.register({"key": "gamma"})          # only FeatureModule instances


@pytest.mark.parametrize("field,value", [("key", "Bad Key"), ("key", "x"), ("key", "../sbom"),
                                         ("version", "1.0"), ("version", "v1.0.0"), ("name", " "), ("description", "")])
def test_module_definitions_are_validated(field, value):
    kwargs = {"key": "alpha", "name": "Alpha", "description": "Alpha module", "version": "1.0.0",
              "is_enabled": lambda _s: True}
    kwargs[field] = value
    with pytest.raises(ValueError):
        FeatureModule(**kwargs)


def test_registry_lists_only_enabled_modules_in_key_order():
    reg = ModuleRegistry()
    for key, on in (("zeta", True), ("alpha", True), ("mid", False)):
        reg.register(_module(key, enabled=on))
    assert [m.key for m in reg] == ["alpha", "mid", "zeta"]
    assert [m.key for m in reg.enabled(get_settings())] == ["alpha", "zeta"]


def test_default_registry_contains_exactly_the_sbom_module():
    # Phase 2A (2026-12-01): the vulnerability analysis module is registered after SBOM and needs it to be enabled.
    # Phase 2B (2026-12-02): the VEX module needs both of them; the registry lists modules in key order.
    # Phase 3 (2026-12-04): container scanning needs SBOM and SBOM vulnerabilities enabled.
    # AI assistant (2026-12-11): independent module, FEATURE_AI_ASSISTANT_ENABLED.
    assert [m.key for m in build_default_registry()] == ["ai-assistant", "container-scanning", "notifications", "sbom", "sbom-vex",
                                                         "sbom-vulnerabilities"]
    assert registry.get("sbom") is SBOM
    assert SBOM.public_info() == SBOM_INFO


# ---------------------------------------------------------------- SBOM feature flag

def test_sbom_flag_defaults_to_false():
    assert Settings.model_fields["feature_sbom_enabled"].default is False
    assert get_settings().feature_sbom_enabled is False
    assert SBOM.is_enabled(get_settings()) is False
    assert registry.enabled(get_settings()) == []


@pytest.mark.parametrize("raw,expected", [("true", True), ("1", True), ("false", False), ("0", False)])
def test_sbom_flag_is_read_from_the_environment(monkeypatch, raw, expected):
    monkeypatch.setenv("FEATURE_SBOM_ENABLED", raw)
    settings = Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1:1/x")
    assert settings.feature_sbom_enabled is expected
    assert SBOM.is_enabled(settings) is expected


def test_sbom_flag_rejects_non_boolean_values(monkeypatch):
    monkeypatch.setenv("FEATURE_SBOM_ENABLED", "maybe")
    with pytest.raises(ValueError):
        Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1:1/x")


# ---------------------------------------------------------------- disabled: nothing changes

def test_mounting_with_every_module_disabled_adds_nothing():
    router = APIRouter(prefix="/api/v1")

    @router.get("/existing")
    def _existing() -> dict:
        return {}

    before_app = FastAPI()
    before_app.include_router(router)
    before = json.dumps(before_app.openapi(), sort_keys=True)
    count = len(router.routes)

    assert mount_enabled_modules(router, _settings(feature_sbom_enabled=False)) == []
    assert len(router.routes) == count
    after_app = FastAPI()
    after_app.include_router(router)
    assert json.dumps(after_app.openapi(), sort_keys=True) == before


def test_running_app_has_no_module_or_sbom_routes_by_default():
    paths = _paths(app)
    assert "/api/v1/modules" not in paths
    assert not [p for p in paths if "sbom" in p.lower()]
    assert not [t for t in app.openapi().get("tags", []) if t.get("name") == "modules"]


def test_discovery_endpoint_is_absent_when_disabled(client, admin_headers):
    assert client.get("/api/v1/modules", headers=admin_headers).status_code == 404
    assert client.get("/api/v1/modules").status_code == 404


# ---------------------------------------------------------------- enabled

SBOM_PATHS = {"/api/v1/sbom/documents", "/api/v1/sbom/documents/{document_id}",
              "/api/v1/sbom/documents/{document_id}/download", "/api/v1/sbom/documents/{document_id}/components",
              "/api/v1/sbom/documents/{document_id}/dependencies",      # checkpoint 3B
              "/api/v1/sbom/components", "/api/v1/sbom/components/{identity_key}",
              "/api/v1/sbom/components/{identity_key}/relationships"}   # checkpoint 5A (read-only inventory)


def test_enabling_sbom_mounts_only_the_discovery_endpoint_and_sbom_routes():
    paths = _paths(_api_app(_settings(feature_sbom_enabled=True)))
    assert paths == {"/api/v1/modules"} | SBOM_PATHS


def test_enabling_sbom_leaves_every_existing_route_untouched():
    """The real API router with SBOM enabled: every existing path and schema is
    unchanged; the discovery endpoint is the only addition."""
    from app.api import api_router

    baseline = app.openapi()
    modules_router = APIRouter(prefix="/api/v1")      # the prefix api_router has
    mount_enabled_modules(modules_router, _settings(feature_sbom_enabled=True))
    enabled_app = FastAPI(title=app.title, description=app.description, version=app.version)
    enabled_app.include_router(api_router)
    enabled_app.include_router(modules_router)
    enabled = enabled_app.openapi()

    api_paths = {p: s for p, s in baseline["paths"].items() if p.startswith("/api/v1/")}   # "/", "/health*" live in main.py
    assert len(api_paths) > 80
    assert set(enabled["paths"]) - set(api_paths) == {"/api/v1/modules"} | SBOM_PATHS
    for path, spec in api_paths.items():
        assert enabled["paths"][path] == spec, path
    for name, schema in baseline["components"]["schemas"].items():
        assert enabled["components"]["schemas"][name] == schema, name


def test_explicitly_registered_module_routers_mount_only_when_enabled():
    on_router, off_router = APIRouter(prefix="/alpha"), APIRouter(prefix="/beta")

    @on_router.get("/ping")
    def _on() -> dict:
        return {}

    @off_router.get("/ping")
    def _off() -> dict:
        return {}

    reg = ModuleRegistry()
    reg.register(_module("alpha", enabled=True, routers=(on_router,)))
    reg.register(_module("beta", enabled=False, routers=(off_router,)))
    assert _paths(_api_app(get_settings(), reg)) == {"/api/v1/modules", "/api/v1/alpha/ping"}


@pytest.fixture
def enabled_client(db):
    """A separate app with SBOM enabled, on the test database session."""
    application = _api_app(_settings(feature_sbom_enabled=True))

    def _override_get_db():
        yield db

    application.dependency_overrides[get_db] = _override_get_db
    with TestClient(application) as test_client:
        yield test_client


def test_discovery_requires_authentication(enabled_client):
    r = enabled_client.get("/api/v1/modules")
    assert r.status_code == 401
    assert r.headers.get("www-authenticate") == "Bearer"
    r = enabled_client.get("/api/v1/modules", headers={"Authorization": "Bearer not-a-token"})
    assert r.status_code == 401


@pytest.mark.parametrize("who", ["admin_headers", "analyst_headers", "viewer_headers", "super_admin_headers"])
def test_discovery_lists_enabled_modules_with_public_fields_only(enabled_client, request, who):
    r = enabled_client.get("/api/v1/modules", headers=request.getfixturevalue(who))
    assert r.status_code == 200
    assert r.json() == {"modules": [SBOM_INFO]}


def test_discovery_never_lists_disabled_modules(db, admin_headers):
    reg = ModuleRegistry()
    reg.register(_module("alpha", enabled=True))
    reg.register(_module("beta", enabled=False))
    application = _api_app(get_settings(), reg)

    def _override_get_db():
        yield db

    application.dependency_overrides[get_db] = _override_get_db
    with TestClient(application) as test_client:
        body = test_client.get("/api/v1/modules", headers=admin_headers).json()
    assert [m["key"] for m in body["modules"]] == ["alpha"]
    assert set(body["modules"][0]) == {"key", "name", "description", "version"}


def test_discovery_refuses_a_deactivated_user(enabled_client, db, analyst, analyst_headers):
    analyst.is_active = False
    db.flush()
    assert enabled_client.get("/api/v1/modules", headers=analyst_headers).status_code == 401
