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

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,   # drop stale connections transparently
    pool_size=5,
    max_overflow=10,
    pool_recycle=1800,
    echo=False,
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
