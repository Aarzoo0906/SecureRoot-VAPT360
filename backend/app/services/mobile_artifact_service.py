"""Mobile artifact upload, validation and storage (Day 2 mobile module).

Validation is structural and never extracts anything:

1. size: non-empty and within MOBILE_UPLOAD_MAX_BYTES (checked while the
   request body is streamed, and again here);
2. name: a plain `*.apk` label, no path components (it is never a path);
3. signature: the file starts with the ZIP local-file header `PK\\x03\\x04`;
4. central directory: readable by `zipfile` without decompressing members;
5. zip-bomb guards from the central directory: entry count, total
   uncompressed size and per-entry / overall compression ratio;
6. entry names: no absolute paths, drive letters or `..` segments;
7. Android shape: `AndroidManifest.xml` and at least one `classes*.dex`.

IPA (iOS) is refused: MobSF 4.6.4 can analyse IPAs, but only the APK path
was validated in the Phase A2 lab, so it is out of the Day 2 MVP scope.
APK contents are never logged; audit events carry hashes and sizes only.
"""
from __future__ import annotations

import hashlib
import io
import re
import uuid
import zipfile
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.asset import Asset
from app.models.enums import AssetType
from app.models.mobile_artifact import MobileArtifact
from app.models.scan_job import ScanJob
from app.models.user import User
from app.services import audit_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed

ZIP_SIGNATURE = b"PK\x03\x04"
_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,195}\.apk$", re.IGNORECASE)
_DEX = re.compile(r"^classes\d*\.dex$")


@dataclass(frozen=True)
class ApkFacts:
    size_bytes: int
    sha256: str
    md5: str
    entry_count: int
    uncompressed_bytes: int


def clean_file_name(name: str | None) -> str:
    """The display label: basename only, must look like `something.apk`."""
    value = (name or "").strip().replace("\\", "/").rsplit("/", 1)[-1]
    if value.lower().endswith(".ipa"):
        raise ValidationFailed("iOS IPA files are not supported in this release; upload an Android APK")
    if not _FILE_NAME.match(value):
        raise ValidationFailed("file name must be a plain name ending in .apk (letters, digits, '.', '_', '-', space)")
    return value


def validate_apk(content: bytes) -> ApkFacts:
    """Raise ValidationFailed with a user-safe reason, else return the facts."""
    settings = get_settings()
    size = len(content)
    if size == 0:
        raise ValidationFailed("the file is empty")
    if size > settings.mobile_upload_max_bytes:
        raise ValidationFailed(f"the file is larger than the {settings.mobile_upload_max_bytes // (1024 * 1024)} MiB upload limit")
    if not content.startswith(ZIP_SIGNATURE):
        raise ValidationFailed("the file is not an APK (missing ZIP signature)")
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            infos = archive.infolist()   # central directory only; no member is decompressed
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, EOFError):
        raise ValidationFailed("the APK archive is corrupt or unreadable") from None

    if not infos:
        raise ValidationFailed("the APK archive is empty")
    if len(infos) > settings.mobile_zip_max_entries:
        raise ValidationFailed(f"the APK has more than {settings.mobile_zip_max_entries} entries")
    total = 0
    names: set[str] = set()
    for info in infos:
        name = info.filename
        if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name) or ".." in name.replace("\\", "/").split("/"):
            raise ValidationFailed("the APK contains an unsafe entry path")
        if info.file_size < 0 or info.compress_size < 0:
            raise ValidationFailed("the APK central directory is inconsistent")
        # Per-entry ratio: a tiny compressed member claiming a huge size is the
        # classic zip bomb. Stored (uncompressed) members have ratio ~1.
        if info.compress_size > 0 and info.file_size / info.compress_size > settings.mobile_zip_max_ratio:
            raise ValidationFailed("the APK contains an entry with an excessive compression ratio (possible zip bomb)")
        if info.compress_size == 0 and info.file_size > 0:
            raise ValidationFailed("the APK central directory is inconsistent")
        total += info.file_size
        if total > settings.mobile_zip_max_uncompressed_bytes:
            raise ValidationFailed("the APK expands beyond the allowed uncompressed size (possible zip bomb)")
        names.add(name)
    if total / size > settings.mobile_zip_max_ratio:
        raise ValidationFailed("the APK has an excessive overall compression ratio (possible zip bomb)")
    if "AndroidManifest.xml" not in names:
        raise ValidationFailed("the file is not an Android APK (no AndroidManifest.xml)")
    if not any(_DEX.match(n) for n in names):
        raise ValidationFailed("the file is not an Android APK (no classes.dex)")
    return ApkFacts(
        size_bytes=size, sha256=hashlib.sha256(content).hexdigest(), md5=hashlib.md5(content, usedforsecurity=False).hexdigest(),
        entry_count=len(infos), uncompressed_bytes=total,
    )


def _mobile_asset(db: Session, asset_id: uuid.UUID) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise NotFoundError("Asset not found")
    if asset.asset_type is not AssetType.MOBILE_APPLICATION:
        raise ValidationFailed("APK uploads are only accepted for mobile_application assets")
    platform = str((asset.attributes or {}).get("platform", "")).lower()
    if platform and platform != "android":
        raise ValidationFailed("this mobile asset is not an Android application; only APK analysis is supported")
    return asset


def store_artifact(db: Session, asset_id: uuid.UUID, file_name: str | None, content: bytes, actor: User) -> MobileArtifact:
    asset = _mobile_asset(db, asset_id)
    label = clean_file_name(file_name)
    facts = validate_apk(content)
    existing = db.scalar(select(MobileArtifact).where(MobileArtifact.asset_id == asset.id, MobileArtifact.sha256 == facts.sha256))
    if existing is not None:
        raise ConflictError("This exact APK has already been uploaded for this asset")
    artifact = MobileArtifact(
        project_id=asset.project_id, asset_id=asset.id, uploaded_by_id=actor.id, file_name=label, platform="android",
        size_bytes=facts.size_bytes, sha256=facts.sha256, md5=facts.md5, entry_count=facts.entry_count,
        uncompressed_bytes=facts.uncompressed_bytes, content=content,
    )
    db.add(artifact)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("This exact APK has already been uploaded for this asset") from None
    audit_service.record(
        db, "mobile_artifact.uploaded", outcome="success", detail=f"APK uploaded ({facts.size_bytes} bytes)", actor=actor,
        project_id=asset.project_id, asset_id=asset.id,
        metadata={"artifact_id": str(artifact.id), "sha256": facts.sha256, "size_bytes": facts.size_bytes,
                  "entry_count": facts.entry_count},
    )
    db.commit()
    db.refresh(artifact)
    return artifact


def list_artifacts(db: Session, asset_id: uuid.UUID) -> list[MobileArtifact]:
    _mobile_asset(db, asset_id)
    return list(db.scalars(select(MobileArtifact).where(MobileArtifact.asset_id == asset_id)
                           .order_by(MobileArtifact.created_at.desc())))


def get_artifact(db: Session, artifact_id: uuid.UUID) -> MobileArtifact:
    artifact = db.get(MobileArtifact, artifact_id)
    if artifact is None:
        raise NotFoundError("Artifact not found")
    return artifact


def require_for_job(db: Session, artifact_id: uuid.UUID | None, asset: Asset) -> MobileArtifact:
    """The artifact a mobsf-static job may analyse: present and of this asset."""
    if artifact_id is None:
        raise ValidationFailed("a mobile static analysis needs an uploaded APK: choose an artifact (artifact_id)")
    artifact = db.get(MobileArtifact, artifact_id)
    if artifact is None or artifact.asset_id != asset.id:
        raise ValidationFailed("the selected APK does not belong to this asset")
    return artifact


def delete_artifact(db: Session, artifact_id: uuid.UUID, actor: User) -> None:
    from app.models.enums import ScanStatus

    artifact = get_artifact(db, artifact_id)
    busy = db.scalar(select(ScanJob.id).where(ScanJob.artifact_id == artifact.id,
                                              ScanJob.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING])))
    if busy is not None:
        raise ConflictError("This APK is used by a queued or running scan; wait for it to finish or cancel it first")
    project_id, asset_id, sha = artifact.project_id, artifact.asset_id, artifact.sha256
    db.delete(artifact)
    audit_service.record(db, "mobile_artifact.deleted", outcome="success", detail="APK deleted", actor=actor,
                         project_id=project_id, asset_id=asset_id, metadata={"artifact_id": str(artifact_id), "sha256": sha})
    db.commit()


def load_artifact_bytes(artifact_id: uuid.UUID) -> tuple[bytes, str, str, str] | None:
    """Worker-side loader: (content, sha256, md5, file_name), or None. A
    short-lived read-only session; nothing is written."""
    from app.db import rls
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        # Worker under RLS (2026-11-23): read in the organisation of the job
        # being executed; with no job context nothing is visible to the role.
        rls.preset_context(db, organization_id=rls.current_job_org(), scope="tenant")
        artifact = db.get(MobileArtifact, artifact_id)
        if artifact is None:
            return None
        return artifact.content, artifact.sha256, artifact.md5, artifact.file_name
