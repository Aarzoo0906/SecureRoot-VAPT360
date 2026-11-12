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
from tests.db_guard import UnsafeTestDatabase, assert_safe_test_database

STRONG_PASSWORD = "Correct-Horse-Battery-9"


def pytest_sessionstart(session: pytest.Session) -> None:
    """Fail fast, before any fixture connects, if the test database is unsafe."""
    settings = get_settings()
    try:
        assert_safe_test_database(settings.test_database_url, settings.database_url)
    except UnsafeTestDatabase as exc:
        raise pytest.UsageError(str(exc)) from None


@pytest.fixture(scope="session")
def test_engine() -> Generator[Engine, None, None]:
    settings = get_settings()
    # Re-checked here as well: fixtures must never run against anything else.
    url = assert_safe_test_database(settings.test_database_url, settings.database_url)
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    command.upgrade(cfg, "head")
    engine = create_engine(url, pool_pre_ping=True)
    yield engine
    engine.dispose()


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


@pytest.fixture
def analyst(db: Session):
    return auth_service.register_user(
        db, email="analyst@example.com", full_name="Ana Lyst", password=STRONG_PASSWORD
    )


@pytest.fixture
def admin(db: Session):
    return auth_service.register_user(
        db,
        email="admin@example.com",
        full_name="Ad Min",
        password=STRONG_PASSWORD,
        role=UserRole.ADMIN,
    )


@pytest.fixture
def viewer(db: Session):
    return auth_service.register_user(
        db,
        email="viewer@example.com",
        full_name="Vee Wer",
        password=STRONG_PASSWORD,
        role=UserRole.VIEWER,
    )


@pytest.fixture
def registration_enabled(monkeypatch):
    """Opt in explicitly; the shipped default is off."""
    monkeypatch.setattr(get_settings(), "allow_public_registration", True)


@pytest.fixture
def registration_disabled(monkeypatch):
    monkeypatch.setattr(get_settings(), "allow_public_registration", False)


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


def _make_project(db: Session, admin, suffix: str) -> Project:
    client_row = Client(name=f"Scope Client {suffix}", created_by_id=admin.id)
    db.add(client_row)
    db.flush()
    project = Project(client_id=client_row.id, name=f"Scope project {suffix}", created_by_id=admin.id)
    db.add(project)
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
