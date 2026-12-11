"""Engine and session factory.

Tables are never created here: schema changes go through Alembic migrations
(`alembic upgrade head`).
"""
from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db import rls, tenancy

tenancy.install()   # projects always take their client's organisation (2026-11-23)
rls.install()       # per-transaction role + tenant context for row-level security

settings = get_settings()



def connection_options(s) -> str:
    """libpq `options` for the P1-2 server-side timeouts (only the non-zero ones)."""
    parts = [f"-c {name}={value}" for name, value in (
        ("statement_timeout", s.db_statement_timeout_ms), ("lock_timeout", s.db_lock_timeout_ms),
        ("idle_in_transaction_session_timeout", s.db_idle_in_transaction_timeout_ms)) if value]
    return " ".join(parts)


_options = connection_options(settings)
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,   # drop stale connections transparently
    pool_size=5,
    max_overflow=10,
    pool_timeout=settings.db_pool_timeout_seconds,   # P1-2: fail fast instead of queueing for 30 s
    pool_recycle=1800,
    echo=False,
    connect_args={"options": _options} if _options else {},
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
    class_=Session,
)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency: one session per request, always closed."""
    db = SessionLocal()
    # Until the caller is authenticated only users/organisations are readable.
    rls.set_context(db, organization_id=None, scope="auth")
    try:
        yield db
    finally:
        db.close()
