"""Uploaded mobile application binaries (Day 2 mobile module).

One row per validated APK uploaded to a `mobile_application` asset. The bytes
live in PostgreSQL (`content`, deferred so listings never load them): the
API runs on the host and the worker in a container, and the database is the
one store both already reach with access control and backups. The platform
cap (MOBILE_UPLOAD_MAX_BYTES, 100 MiB by default) keeps this reasonable.

Nothing here is extracted or executed. Validation (signature, central
directory, zip-bomb ratios) happens before the row is written; analysis is
done by MobSF in its own isolated container.
"""
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, LargeBinary, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, deferred, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.asset import Asset


class MobileArtifact(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "mobile_artifacts"
    __table_args__ = (
        # The same binary uploaded twice to one asset is one artifact.
        UniqueConstraint("asset_id", "sha256", name="uq_mobile_artifacts_asset_id_sha256"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    uploaded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    # Display label only (validated: no path, .apk). Never used as a path.
    file_name: Mapped[str] = mapped_column(String(200), nullable=False)
    platform: Mapped[str] = mapped_column(String(16), nullable=False, default="android", server_default="android")
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    # MobSF identifies scans by MD5; kept so the adapter can verify its upload.
    md5: Mapped[str] = mapped_column(String(32), nullable=False)
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False)
    uncompressed_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    content: Mapped[bytes] = deferred(mapped_column(LargeBinary, nullable=False))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    asset: Mapped["Asset"] = relationship()

    def __repr__(self) -> str:
        return f"<MobileArtifact {self.file_name} {self.sha256[:12]}>"
