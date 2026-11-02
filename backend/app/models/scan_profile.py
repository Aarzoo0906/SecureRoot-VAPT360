from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import ScanModule, db_enum

if TYPE_CHECKING:
    from app.models.scan_job import ScanJob


class ScanProfile(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A predefined, safe way of running one assessment module.

    A profile names a scanner adapter from the server-side registry and holds
    a structured configuration validated against that module's schema. It
    never contains commands, executable paths or credentials. The existence
    of a profile does not mean the adapter is implemented; see
    `scan_profile_service.ADAPTERS`.
    """

    __tablename__ = "scan_profiles"

    # Stable machine identifier used by seeds and docs, e.g. "web-passive".
    key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    module: Mapped[ScanModule] = mapped_column(
        db_enum(ScanModule, "scan_module"), nullable=False, index=True
    )
    # Must be a key of scan_profile_service.ADAPTERS; validated by the service.
    scanner_adapter: Mapped[str] = mapped_column(String(100), nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )

    # passive_deletes="all": the ORM must not null out profile_id on delete;
    # the database RESTRICT rule is what protects job history.
    scan_jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="profile", passive_deletes="all"
    )

    def __repr__(self) -> str:
        return f"<ScanProfile {self.key} ({self.module.value})>"
