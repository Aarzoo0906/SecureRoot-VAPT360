from fastapi import APIRouter

from app.api.routes import (
    assets,
    audit,
    auth,
    authorizations,
    clients,
    dashboard,
    findings,
    imports,
    members,
    mobile,
    organization,
    platform,
    projects,
    reports,
    scan_jobs,
    scan_profiles,
    scope,
    search,
    specifications,
    users,
    workers,
)
from app.modules import mount_enabled_modules

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(clients.router)
api_router.include_router(projects.router)
api_router.include_router(members.router)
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
api_router.include_router(specifications.asset_router)
api_router.include_router(specifications.router)
api_router.include_router(reports.project_reports_router)
api_router.include_router(reports.reports_router)
api_router.include_router(reports.org_reports_router)
api_router.include_router(workers.router)
api_router.include_router(dashboard.router)
api_router.include_router(search.router)
api_router.include_router(mobile.asset_router)
api_router.include_router(mobile.router)
api_router.include_router(imports.router)
api_router.include_router(organization.router)   # 2026-11-23 multi-tenancy
api_router.include_router(platform.router)

# Optional feature modules (2026-11-27), after every core router. With every
# module disabled (the default) this adds nothing at all (app/modules).
mount_enabled_modules(api_router)

__all__ = ["api_router"]
