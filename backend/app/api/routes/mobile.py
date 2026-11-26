"""Mobile artifact endpoints (Day 2 mobile module).

    POST   /assets/{asset_id}/mobile-artifacts?file_name=app.apk   analyst, admin   raw APK body (201)
    GET    /assets/{asset_id}/mobile-artifacts                     analyst, admin   list (metadata only)
    GET    /mobile-artifacts/{id}                                  analyst, admin   metadata
    DELETE /mobile-artifacts/{id}                                  admin            delete (204)

The upload body is the raw file (Content-Type application/vnd.android.package-archive
or application/octet-stream), not multipart: no extra parser dependency, and
the body is streamed with a hard byte cap so an oversized upload is refused
before it is held in memory. Content-Length is required and checked first.

Permission rationale matches the OpenAPI import: uploading the binary to
assess is assessment work on an existing asset (analysts may), deleting
evidence is an administrator action. Project membership is enforced through
the asset's project (404 for non-members, so ids never leak).
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.access import WRITE, ensure_resource
from app.core import rate_limit
from app.api.deps import require_tenant_member, require_admin, require_analyst_or_admin
from app.core.config import get_settings
from app.db.session import get_db
from app.models.asset import Asset
from app.models.mobile_artifact import MobileArtifact
from app.models.user import User
from app.schemas.mobile_artifact import MobileArtifactResponse
from app.services import mobile_artifact_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed

asset_router = APIRouter(prefix="/assets", tags=["mobile"])
router = APIRouter(prefix="/mobile-artifacts", tags=["mobile"])

ACCEPTED_TYPES = {"application/vnd.android.package-archive", "application/octet-stream"}


def _http(exc: NotFoundError | ConflictError | ValidationFailed) -> HTTPException:
    if isinstance(exc, NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, exc.detail)
    if isinstance(exc, ValidationFailed):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, exc.detail)
    return HTTPException(status.HTTP_409_CONFLICT, exc.detail)


async def _read_capped(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is None or not declared.isdigit():
        raise HTTPException(status.HTTP_411_LENGTH_REQUIRED, "Content-Length is required for uploads")
    if int(declared) > limit:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"the file is larger than the {limit // (1024 * 1024)} MiB upload limit")
    chunks: list[bytes] = []
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > limit:   # a lying Content-Length cannot get past the cap
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"the file is larger than the {limit // (1024 * 1024)} MiB upload limit")
        chunks.append(chunk)
    return b"".join(chunks)


@asset_router.post("/{asset_id}/mobile-artifacts", response_model=MobileArtifactResponse, status_code=status.HTTP_201_CREATED)
async def upload_artifact(
    asset_id: uuid.UUID,
    request: Request,
    file_name: str = Query(min_length=5, max_length=200),
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, Asset, asset_id, WRITE, not_found="Asset not found")
    # Counted before the body is read: a refused request never buffers the file.
    rate_limit.enforce(rate_limit.MOBILE_UPLOAD, str(current_user.id))
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type not in ACCEPTED_TYPES:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                            "send the APK as application/vnd.android.package-archive or application/octet-stream")
    content = await _read_capped(request, get_settings().mobile_upload_max_bytes)
    try:
        return mobile_artifact_service.store_artifact(db, asset_id, file_name, content, current_user)
    except (NotFoundError, ValidationFailed, ConflictError) as exc:
        raise _http(exc) from None


@asset_router.get("/{asset_id}/mobile-artifacts", response_model=list[MobileArtifactResponse])
def list_artifacts(asset_id: uuid.UUID, current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db)):
    ensure_resource(db, current_user, Asset, asset_id, not_found="Asset not found")
    try:
        return mobile_artifact_service.list_artifacts(db, asset_id)
    except (NotFoundError, ValidationFailed) as exc:
        raise _http(exc) from None


@router.get("/{artifact_id}", response_model=MobileArtifactResponse)
def get_artifact(artifact_id: uuid.UUID, current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db)):
    return ensure_resource(db, current_user, MobileArtifact, artifact_id, not_found="Artifact not found")


@router.delete("/{artifact_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_artifact(artifact_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)) -> Response:
    ensure_resource(db, current_user, MobileArtifact, artifact_id, WRITE, not_found="Artifact not found")
    try:
        mobile_artifact_service.delete_artifact(db, artifact_id, current_user)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
