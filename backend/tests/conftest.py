"""Test fixtures.

Database: the suite requires TEST_DATABASE_URL, migrates that database to
head once per session and uses it. There is deliberately NO fallback to
DATABASE_URL: `tests/db_guard.py` refuses to start unless the configured URL
is unmistakably a separate test database (Day 19 hardening). Every test runs
inside one outer transaction that is rolled back, so no rows are left behind. Service code may call `session.commit()`: with
`join_transaction_mode="create_savepoint"` those commits only release a
SAVEPOINT inside the outer transaction.
"""
from collections.abc import Generator

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.core.config import BACKEND_DIR, get_settings
from app.db.session import get_db
from app.main import app
from app.models.enums import UserRole
from app.services import auth_service
from tests.db_guard import UnsafeTestDatabase, assert_safe_test_database, verify_test_database_identity

STRONG_PASSWORD = "Correct-Horse-Battery-9"


def pytest_sessionstart(session: pytest.Session) -> None:
    """Fail fast, before any fixture connects, if the test database is unsafe."""
    settings = get_settings()
    try:
        assert_safe_test_database(settings.test_database_url, settings.database_url)
    except UnsafeTestDatabase as exc:
        raise pytest.UsageError(str(exc)) from None
    # Fixtures run as the table owner. DB_SESSION_ROLE from backend/.env (the
    # live API's RLS role) must not leak in; tests/test_rls.py and the worker
    # RLS tests switch roles explicitly.
    settings.db_session_role = None
    _maybe_use_low_memory_test_hasher()


def _maybe_use_low_memory_test_hasher() -> None:
    """RW-08 (opt-in, test sessions only): VAPT360_TEST_ARGON2_LOW_MEMORY=1 replaces the Argon2id hasher of THIS
    process with low-memory parameters, because the production policy (64 MiB per hash, parallelism 4) fails with
    `HashingError: Memory allocation error` on hosts with < 1 GB free RAM. Hashes stay Argon2id and verification is
    unchanged (the parameters are stored in each hash). Default: off; production code and settings are untouched."""
    import os

    if os.environ.get("VAPT360_TEST_ARGON2_LOW_MEMORY") != "1":
        return
    from argon2 import PasswordHasher

    from app.core import security

    security._hasher = PasswordHasher(time_cost=1, memory_cost=8 * 1024, parallelism=1)


def pytest_report_header(config):
    """Evidence line: the password-hashing parameters THIS test process actually uses (RW-08)."""
    _maybe_use_low_memory_test_hasher()          # idempotent; independent of hook order
    from app.core import security
    h = security._hasher
    return f"vapt360 test password hasher: argon2id t={h.time_cost} m={h.memory_cost} p={h.parallelism}"


@pytest.fixture(scope="session")
def test_engine() -> Generator[Engine, None, None]:
    settings = get_settings()
    # Re-checked here as well: fixtures must never run against anything else.
    url = assert_safe_test_database(settings.test_database_url, settings.database_url)
    engine = create_engine(url, pool_pre_ping=True)
    # P1-8: prove the LIVE identity (cluster system identifier, database, owner, disposable marker) before the
    # first migration or write. A matching URL alone is not enough.
    try:
        with engine.connect() as conn:
            verify_test_database_identity(conn)
    except UnsafeTestDatabase as exc:
        engine.dispose()
        pytest.exit(str(exc), returncode=4)
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    command.upgrade(cfg, "head")
    # Operational readiness: code that opens its *own* session (worker lease
    # renewer and liveness, adapter document loaders, the DB health route)
    # must land on the test database too, never on DATABASE_URL. Before this,
    # app.db.session stayed bound to the development database under pytest.
    import app.main as main_module
    from app.db import session as session_module
    previous_bind, previous_engine = session_module.SessionLocal.kw.get("bind"), main_module.engine
    session_module.SessionLocal.configure(bind=engine)
    main_module.engine = engine
    yield engine
    session_module.SessionLocal.configure(bind=previous_bind)
    main_module.engine = previous_engine
    engine.dispose()


@pytest.fixture(scope="session", autouse=True)
def _app_sessions_use_test_database(test_engine: Engine) -> Generator[None, None, None]:
    """Bind app-level sessions to the test database for every test, including
    those that never request `db` (see test_engine)."""
    yield


@pytest.fixture
def db(test_engine: Engine) -> Generator[Session, None, None]:
    connection = test_engine.connect()
    outer = connection.begin()
    session = Session(
        bind=connection, join_transaction_mode="create_savepoint", expire_on_commit=False
    )
    try:
        yield session
    finally:
        session.close()
        outer.rollback()
        connection.close()


@pytest.fixture
def client(db: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)


def _join_existing_projects(db: Session, user):
    """Day 28: the shared fixture users belong to the shared fixture projects
    (mirrors the migration backfill: role = global role). Projects created
    later through the API get no automatic members, as in production."""
    from sqlalchemy import select as _select
    from app.models.project import Project as _Project
    from app.models.project_member import ProjectMember as _Member
    for pid in db.scalars(_select(_Project.id)):
        db.add(_Member(project_id=pid, user_id=user.id, role=user.role.value, origin="backfill"))
    db.commit()
    return user


@pytest.fixture
def analyst(db: Session):
    return _join_existing_projects(db, auth_service.register_user(
        db, organization_id=auth_service.default_organization_id(db), email="analyst@example.com", full_name="Ana Lyst", password=STRONG_PASSWORD
    ))


@pytest.fixture
def admin(db: Session):
    return auth_service.register_user(
        db, organization_id=auth_service.default_organization_id(db),
        email="admin@example.com",
        full_name="Ad Min",
        password=STRONG_PASSWORD,
        role=UserRole.ADMIN,
    )


@pytest.fixture
def super_admin(db: Session):
    """Platform operator: no organisation, no tenant data access (2026-11-23)."""
    return auth_service.register_user(
        db, email="super@example.com", full_name="Platform Operator", password=STRONG_PASSWORD,
        role=UserRole.SUPER_ADMIN,
    )


@pytest.fixture
def viewer(db: Session):
    return _join_existing_projects(db, auth_service.register_user(
        db, organization_id=auth_service.default_organization_id(db),
        email="viewer@example.com",
        full_name="Vee Wer",
        password=STRONG_PASSWORD,
        role=UserRole.VIEWER,
    ))


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PASSWORD})
    assert response.status_code == 200, response.text
    return bearer(response.json()["access_token"])


@pytest.fixture
def analyst_headers(client: TestClient, analyst) -> dict[str, str]:
    return _login(client, analyst.email)


@pytest.fixture
def admin_headers(client: TestClient, admin) -> dict[str, str]:
    return _login(client, admin.email)


@pytest.fixture
def super_admin_headers(client: TestClient, super_admin) -> dict[str, str]:
    return _login(client, super_admin.email)


@pytest.fixture
def viewer_headers(client: TestClient, viewer) -> dict[str, str]:
    return _login(client, viewer.email)


# --------------------------------------------------------------------------
# Day 7 fixtures: two projects, one asset each, and an active authorization.
# --------------------------------------------------------------------------
from datetime import UTC, datetime, timedelta  # noqa: E402

from app.models.asset import Asset  # noqa: E402
from app.models.client import Client  # noqa: E402
from app.models.enums import AssetType  # noqa: E402
from app.models.project import Project  # noqa: E402
from app.schemas.authorization import AuthorizationCreate  # noqa: E402
from app.services import authorization_service  # noqa: E402


def default_org_id(db: Session):
    """The seeded default organisation (migration b6e2f8a4c1d7)."""
    return auth_service.default_organization_id(db)


def _make_project(db: Session, admin, suffix: str) -> Project:
    client_row = Client(name=f"Scope Client {suffix}", created_by_id=admin.id)
    db.add(client_row)
    db.flush()
    project = Project(client_id=client_row.id, name=f"Scope project {suffix}", created_by_id=admin.id)
    db.add(project)
    db.commit()
    # Day 28: existing fixture users (analyst/viewer) become members, role = global role.
    from sqlalchemy import select as _select
    from app.models.enums import UserRole as _Role
    from app.models.project_member import ProjectMember as _Member
    from app.models.user import User as _User
    for user in db.scalars(_select(_User).where(_User.role.notin_([_Role.ADMIN, _Role.SUPER_ADMIN]))):
        db.add(_Member(project_id=project.id, user_id=user.id, role=user.role.value, origin="backfill"))
    db.commit()
    return project


def _make_asset(db: Session, project: Project, target: str) -> Asset:
    asset = Asset(project_id=project.id, name=target, asset_type=AssetType.DOMAIN, target=target)
    db.add(asset)
    db.commit()
    return asset


@pytest.fixture
def project_a(db: Session, admin) -> Project:
    return _make_project(db, admin, "A")


@pytest.fixture
def project_b(db: Session, admin) -> Project:
    return _make_project(db, admin, "B")


@pytest.fixture
def asset_a(db: Session, project_a: Project) -> Asset:
    return _make_asset(db, project_a, "a.example.com")


@pytest.fixture
def asset_a2(db: Session, project_a: Project) -> Asset:
    return _make_asset(db, project_a, "a2.example.com")


@pytest.fixture
def asset_b(db: Session, project_b: Project) -> Asset:
    return _make_asset(db, project_b, "b.example.com")


def authorization_body(**overrides) -> dict:
    now = datetime.now(UTC)
    body = {
        "reference": "SOW-2026-001",
        "authorized_party": "Example Corp",
        "authorized_by_name": "Jane Signatory",
        "valid_from": (now - timedelta(days=1)).isoformat(),
        "valid_until": (now + timedelta(days=30)).isoformat(),
        "document_reference": "contracts/example-corp-sow-2026-001.pdf",
        "status": "active",
    }
    body.update(overrides)
    return body


@pytest.fixture
def authorization(db: Session, project_a: Project, admin):
    """An active authorization for project A, valid from yesterday for 30 days."""
    data = AuthorizationCreate(**authorization_body())
    return authorization_service.create_authorization(db, project_a.id, data, admin)


# Scanner name resolution never leaves the test process (operational
# readiness: Nmap targets are resolved by the platform, not by Nmap). The
# fixture assets' names map to public, never-contacted addresses; any
# other name fails closed.
TEST_DNS = {"a.example.com": ["93.184.215.9"], "a2.example.com": ["93.184.215.10"], "b.example.com": ["93.184.215.11"]}


@pytest.fixture(autouse=True)
def _no_real_dns_for_scanners(monkeypatch):
    import app.scanners.network.nmap as nmap_module

    def resolver(host: str) -> list[str]:
        if host in TEST_DNS:
            return list(TEST_DNS[host])
        raise OSError("test DNS: unknown name")

    monkeypatch.setattr(nmap_module, "system_resolver", resolver)


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    """Day 28: rate-limit counters are process-wide; start every test clean."""
    from app.core.rate_limit import limiter
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture
def planned_profile(db, monkeypatch):
    """A registered-but-unimplemented adapter and a profile using it.

    Every registered adapter is implemented, so the "planned" refusal paths
    (API, rerun, worker) are exercised with this temporary network-module one
    (cloud modules were retired on 2026-11-23).
    It exists only in the in-process registry for the duration of the test."""
    from app.models.enums import AssetType, ScanModule
    from app.scanners.base import AdapterCapabilities, PlannedAdapter
    from app.scanners.registry import registry
    from app.scanners.schemas import ExecutionMode
    from app.services import scan_profile_service

    adapter = PlannedAdapter(AdapterCapabilities(
        scanner_id="future-network", display_name="Future network tool", module=ScanModule.NETWORK,
        asset_types=frozenset({AssetType.HOST}), execution_mode=ExecutionMode.SUBPROCESS, implemented=False,
    ))
    monkeypatch.setitem(registry._adapters, "future-network", adapter)
    profile = scan_profile_service.create_profile(db, key="future-network-planned", name="Future network tool (planned)",
                                                  module=ScanModule.NETWORK, scanner_adapter="future-network", config={})
    db.commit()
    return profile
