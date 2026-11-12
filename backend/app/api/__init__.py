from fastapi import APIRouter

from app.api.routes import (
    assets,
    audit,
    auth,
    authorizations,
    clients,
    findings,
    projects,
    scan_jobs,
    scan_profiles,
    scope,
    users,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(clients.router)
api_router.include_router(projects.router)
api_router.include_router(assets.project_assets_router)
api_router.include_router(assets.router)
api_router.include_router(authorizations.project_authorizations_router)
api_router.include_router(authorizations.router)
api_router.include_router(scope.router)
api_router.include_router(scope.asset_router)
api_router.include_router(scan_profiles.router)
api_router.include_router(scan_jobs.project_scan_jobs_router)
api_router.include_router(scan_jobs.router)
api_router.include_router(audit.router)
api_router.include_router(findings.router)

__all__ = ["api_router"]
