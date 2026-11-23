"""Tenant (Phase 1 multi-tenancy, 2026-11-23).

An organisation is an independent customer of the platform. Every user except
a platform super admin belongs to exactly one organisation; clients and
projects belong to one organisation, and everything a project owns (assets,
authorizations, scope, scans, findings, comments, specifications, mobile
artifacts, reports) inherits the organisation through its project.

Isolation is enforced in `app.services.access_service` (primary) and by
PostgreSQL row-level security (defence in depth, migration b6e2f8a4c1d7).
"""
import enum

from sqlalchemy import String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import db_enum


class OrganizationStatus(str, enum.Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"


# Seeded by migration b6e2f8a4c1d7: every pre-tenancy row was assigned here.
DEFAULT_ORGANIZATION_SLUG = "secureroot"


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(63), nullable=False, unique=True, index=True)
    status: Mapped[OrganizationStatus] = mapped_column(
        db_enum(OrganizationStatus, "organization_status"),
        nullable=False, default=OrganizationStatus.ACTIVE, server_default=text("'active'"),
    )
    contact_email: Mapped[str | None] = mapped_column(String(255))

    def __repr__(self) -> str:
        return f"<Organization {self.slug}>"
