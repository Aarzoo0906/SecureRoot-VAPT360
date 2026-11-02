import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_analyst_or_admin
from app.db.session import get_db
from app.models.enums import ScanModule
from app.models.scan_profile import ScanProfile
from app.models.user import User
from app.schemas.scan_profile import ScanProfileResponse
from app.services import scan_profile_service
from app.services.exceptions import ConflictError, NotFoundError

router = APIRouter(prefix="/scan-profiles", tags=["scan-profiles"])


def _to_response(profile: ScanProfile) -> ScanProfileResponse:
    adapter = scan_profile_service.adapter_for(profile)
    return ScanProfileResponse(
        id=profile.id,
        key=profile.key,
        name=profile.name,
        description=profile.description,
        module=profile.module,
        scanner_adapter=profile.scanner_adapter,
        adapter_implemented=adapter.implemented,
        supported_asset_types=scan_profile_service.supported_asset_types(profile),
        config=profile.config,
        is_enabled=profile.is_enabled,
        created_at=profile.created_at,
        updated_at=profile.updated_at,
    )


@router.get("", response_model=list[ScanProfileResponse])
def list_scan_profiles(
    module: ScanModule | None = Query(default=None),
    include_disabled: bool = Query(default=False),
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Profiles are read-only over HTTP; they are seeded by migration."""
    try:
        return [
            _to_response(p)
            for p in scan_profile_service.list_profiles(
                db, module=module, include_disabled=include_disabled
            )
        ]
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=exc.detail) from None


@router.get("/{profile_id}", response_model=ScanProfileResponse)
def get_scan_profile(
    profile_id: uuid.UUID,
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    try:
        return _to_response(scan_profile_service.get_profile(db, profile_id))
    except NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=exc.detail) from None
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=exc.detail) from None
