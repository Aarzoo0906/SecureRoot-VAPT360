"""Report import endpoint (Phase 1).

    POST /projects/{project_id}/assets/{asset_id}/imports/{kind}   analyst, admin   raw report body (201)

`kind` is `greenbone` (application/xml or text/xml); it is the only import
format (VMware was removed with the cloud categories). The body is the raw file,
read with a hard byte cap (IMPORT_MAX_BYTES, at most 10 MiB) after the
Content-Length check. The asset must be approved for the format's module,
exactly as for a scan; nothing is executed and the file is not stored.
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.access import WRITE, ensure_project
from app.api.deps import require_analyst_or_admin
from app.api.routes.mobile import _read_capped
from app.api.routes.scan_jobs import _http
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.user import User
from app.schemas.scan_job import ScanJobResponse
from app.services import report_import_service
from app.services.exceptions import ServiceError

router = APIRouter(prefix="/projects", tags=["imports"])


class ImportResponse(BaseModel):
    scan_job: ScanJobResponse
    summary: dict[str, str | int | float | bool | None]


@router.post("/{project_id}/assets/{asset_id}/imports/{kind}", response_model=ImportResponse,
             status_code=status.HTTP_201_CREATED)
async def import_report(
    project_id: uuid.UUID,
    asset_id: uuid.UUID,
    request: Request,
    kind: str = Path(pattern=r"^greenbone$"),
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    ensure_project(db, current_user, project_id, WRITE)
    rate_limit.enforce(rate_limit.REPORT_IMPORT, str(current_user.id))
    try:
        adapter = report_import_service.adapter_for_kind(kind)
    except ServiceError as exc:
        raise _http(exc) from None
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type not in adapter.content_types:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                            f"send the report as {' or '.join(sorted(adapter.content_types))}")
    content = await _read_capped(request, get_settings().import_max_bytes)
    try:
        job, summary = report_import_service.import_report(db, project_id, asset_id, kind, content, current_user)
    except ServiceError as exc:
        raise _http(exc) from None
    return ImportResponse(scan_job=ScanJobResponse.model_validate(job), summary=summary)
