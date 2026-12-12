from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api import api_router
from app.core.config import get_settings
from app.db.runtime_security import verify_runtime_database_security
from app.db.session import engine

settings = get_settings()

# The API cannot run without a signing key. Fail at import time rather than
# on the first login so a misconfigured deployment never comes up half-working.
if not settings.jwt_secret_key:
    raise RuntimeError("JWT_SECRET_KEY must be set to run the API (see backend/.env.example)")



@asynccontextmanager
async def lifespan(_app: FastAPI):
    # P0-1: refuse to serve when the database login could bypass row-level security (superuser, BYPASSRLS,
    # table owner, unprotected tenant tables). Runs before the first request is accepted.
    verify_runtime_database_security(engine, settings, component="api")
    yield


app = FastAPI(
    title=settings.app_name,
    description="Centralized Vulnerability Assessment and Penetration Testing Platform",
    version=settings.app_version,
    lifespan=lifespan,
)

# Allowed browser origins come from CORS_ORIGINS (backend/.env); the default
# matches the Vite dev server so local development keeps working unchanged.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    # X-VAPT360-Request: the CSRF header required by /auth/refresh and
    # /auth/logout (refresh-cookie sessions). Without it the browser's
    # preflight fails and a reload cannot restore the session.
    allow_headers=["Content-Type", "Authorization", "X-VAPT360-Request"],
    # Day 25: the browser needs the report's filename and id from a download.
    expose_headers=["Content-Disposition", "X-Report-Id", "X-Total-Count"],
)

app.include_router(api_router)


@app.get("/")
async def root():
    return {
        "message": "Welcome to AutoInspect by SecureRoot API",
        "status": "running",
        "version": settings.app_version,
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "application": "AutoInspect by SecureRoot",
    }


@app.get("/health/db")
def database_health_check():
    """Round-trip to PostgreSQL. Never echoes the connection URL or error text."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "database": "disconnected"},
        )
    return {"status": "healthy", "database": "connected"}
