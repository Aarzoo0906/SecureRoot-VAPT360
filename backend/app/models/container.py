"""Container image scanning (Phase 3; migration e5a7c9b1d3f4).

    organizations ─< container_registries                      (org-level, admin-managed; no secret ever stored)
    projects ─< assets(container_image) ─< container_image_scan_results   (one per scan job; worker-written)
                                         ─< container_images              (one per observed digest; API-written)

* container_registries: the registries an organisation may scan from. The host must also be on the operator
  allowlist (CONTAINER_REGISTRY_ALLOWLIST). `credential_ref` is only the NAME of an operator-mounted secret file
  (app/modules/container/credentials.py); credentials are never stored, returned or logged.
* container_image_scan_results: what one container scan job produced: the resolved, verified digests, pull
  statistics and the scanner's CycloneDX SBOM bytes until they are imported. Written by the scanner worker in the
  same transaction that completes the job (worker role: INSERT + SELECT only). Import (API side) records the
  SBOM document and clears the duplicate bytes.
* container_images: the digests seen per image asset (first/last seen, last scan, current SBOM document): the image
  history, tag drift and the link from an image to its SBOM, vulnerabilities and findings. API-written.

Every table carries organization_id and project_id (where applicable) and is under RLS (tenant_isolation).
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, Integer, LargeBinary,
    String, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, deferred, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

AUTH_MODES = ("anonymous", "secret_ref")
IMPORT_STATUSES = ("pending", "imported", "failed")
PLATFORMS = ("linux/amd64", "linux/arm64")
_DIGEST = "'^sha256:[0-9a-f]{64}$'"
_SHA256 = "'^[0-9a-f]{64}$'"
_REF = "'^[a-z0-9][a-z0-9_-]{0,63}$'"
_CODE = "'^[a-z0-9_]{1,60}$'"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class ContainerRegistry(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "container_registries"
    __table_args__ = (
        UniqueConstraint("organization_id", "host", name="uq_container_registries_org_host"),
        CheckConstraint(_in("auth_mode", AUTH_MODES), name="auth_mode_values"),
        CheckConstraint("(auth_mode = 'anonymous' AND credential_ref IS NULL) OR "
                        f"(auth_mode = 'secret_ref' AND credential_ref IS NOT NULL AND credential_ref ~ {_REF})",
                        name="credential_ref_shape"),
        CheckConstraint("host ~ '^[a-z0-9][a-z0-9.-]{0,252}(:[0-9]{1,5})?$'", name="host_format"),
        CheckConstraint("char_length(name) BETWEEN 1 AND 100", name="name_length"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    host: Mapped[str] = mapped_column(String(260), nullable=False)          # canonical registry name
    auth_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="anonymous")
    credential_ref: Mapped[str | None] = mapped_column(String(64))         # NAME of an operator secret file only
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))


class ContainerImageScanResult(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "container_image_scan_results"
    __table_args__ = (
        ForeignKeyConstraint(["asset_id", "project_id"], ["assets.id", "assets.project_id"],
                             name="fk_container_image_scan_results_asset_project", ondelete="CASCADE"),
        UniqueConstraint("scan_job_id", name="uq_container_image_scan_results_scan_job_id"),
        CheckConstraint(f"resolved_digest ~ {_DIGEST} AND manifest_digest ~ {_DIGEST} AND config_digest ~ {_DIGEST}",
                        name="digest_formats"),
        CheckConstraint(f"requested_digest IS NULL OR requested_digest ~ {_DIGEST}", name="requested_digest_format"),
        CheckConstraint("requested_digest IS NULL OR requested_digest = resolved_digest", name="pinned_digest_verified"),
        CheckConstraint(f"index_digest IS NULL OR index_digest ~ {_DIGEST}", name="index_digest_format"),
        CheckConstraint(_in("platform", PLATFORMS), name="platform_values"),
        CheckConstraint(_in("import_status", IMPORT_STATUSES), name="import_status_values"),
        CheckConstraint(f"sbom_sha256 ~ {_SHA256}", name="sbom_sha256_format"),
        CheckConstraint("sbom_content IS NULL OR octet_length(sbom_content) = sbom_size", name="sbom_content_matches_size"),
        CheckConstraint("import_status <> 'pending' OR sbom_content IS NOT NULL", name="pending_keeps_content"),
        CheckConstraint("import_status <> 'imported' OR (sbom_document_id IS NOT NULL AND sbom_content IS NULL)",
                        name="imported_is_linked"),
        CheckConstraint(f"import_error_code IS NULL OR import_error_code ~ {_CODE}", name="import_error_code_format"),
        CheckConstraint("layer_count >= 1 AND compressed_bytes >= 0 AND uncompressed_bytes >= 0 AND sbom_size > 0",
                        name="sizes_valid"),
        Index("ix_container_image_scan_results_asset_created", "asset_id", "created_at"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    scan_job_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="CASCADE"),
                                                   nullable=False)
    image_reference: Mapped[str] = mapped_column(String(500), nullable=False)    # canonical, as scanned
    registry_host: Mapped[str] = mapped_column(String(260), nullable=False)
    repository: Mapped[str] = mapped_column(String(255), nullable=False)
    tag: Mapped[str | None] = mapped_column(String(128))
    requested_digest: Mapped[str | None] = mapped_column(String(71))            # pinned by the asset reference
    resolved_digest: Mapped[str] = mapped_column(String(71), nullable=False)    # index digest, or manifest digest
    index_digest: Mapped[str | None] = mapped_column(String(71))
    manifest_digest: Mapped[str] = mapped_column(String(71), nullable=False)    # the platform image manifest
    config_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    manifest_media_type: Mapped[str] = mapped_column(String(100), nullable=False)
    platform: Mapped[str] = mapped_column(String(20), nullable=False)
    layer_count: Mapped[int] = mapped_column(Integer, nullable=False)
    compressed_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    uncompressed_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    scanner: Mapped[str] = mapped_column(String(50), nullable=False)
    scanner_version: Mapped[str | None] = mapped_column(String(50))
    sbom_format: Mapped[str] = mapped_column(String(30), nullable=False, default="cyclonedx-json")
    sbom_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    sbom_size: Mapped[int] = mapped_column(Integer, nullable=False)
    sbom_content: Mapped[bytes | None] = deferred(mapped_column(LargeBinary))
    import_status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    import_error_code: Mapped[str | None] = mapped_column(String(60))
    sbom_document_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sbom_documents.id", ondelete="SET NULL"))
    imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ContainerImage(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "container_images"
    __table_args__ = (
        ForeignKeyConstraint(["asset_id", "project_id"], ["assets.id", "assets.project_id"],
                             name="fk_container_images_asset_project", ondelete="CASCADE"),
        UniqueConstraint("asset_id", "digest", "platform", name="uq_container_images_asset_digest_platform"),
        CheckConstraint(f"digest ~ {_DIGEST}", name="digest_format"),
        CheckConstraint(_in("platform", PLATFORMS), name="platform_values"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    registry_host: Mapped[str] = mapped_column(String(260), nullable=False)
    repository: Mapped[str] = mapped_column(String(255), nullable=False)
    tag: Mapped[str | None] = mapped_column(String(128))
    digest: Mapped[str] = mapped_column(String(71), nullable=False)
    platform: Mapped[str] = mapped_column(String(20), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_scan_result_id: Mapped[uuid.UUID | None] = mapped_column(   # explicit name: the convention's would exceed 63
        UUID(as_uuid=True), ForeignKey("container_image_scan_results.id", ondelete="SET NULL",
                                       name="fk_container_images_last_scan_result"))
    sbom_document_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sbom_documents.id", ondelete="SET NULL"))
    component_count: Mapped[int | None] = mapped_column(Integer)
