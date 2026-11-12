"""API schemas for findings. Responses are built from these, never from the
ORM rows directly, so nothing leaves the service that is not listed here."""
from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import AssetType, Confidence, FindingStatus, Severity

SortField = Literal["last_seen_at", "first_seen_at", "severity", "status", "title", "occurrence_count"]
SortOrder = Literal["asc", "desc"]


class FindingAssetSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    asset_type: AssetType
    target: str


class FindingSummaryItem(BaseModel):
    """List row."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    asset_id: uuid.UUID
    asset: FindingAssetSummary
    title: str
    severity: Severity
    severity_source: str
    scanner_severity: str | None
    confidence: Confidence
    status: FindingStatus
    scanner: str
    scanner_reference: str | None
    location: str | None
    cwe_id: str | None
    cve_ids: list[str]
    cvss_score: Decimal | None
    correlation_key: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    occurrence_count: int
    reopened_count: int
    status_changed_at: datetime | None
    resolved_at: datetime | None
    risk_accepted_until: datetime | None
    created_at: datetime
    updated_at: datetime


class FindingOccurrenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_job_id: uuid.UUID
    seen_at: datetime
    scanner_version: str | None
    severity: Severity
    raw_reference: str | None
    evidence_excerpt: str | None
    evidence_sha256: str | None
    metadata: dict = Field(validation_alias="metadata_", default_factory=dict)


class FindingStatusChangeResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    from_status: FindingStatus | None
    to_status: FindingStatus
    changed_by_id: uuid.UUID | None
    changed_by_email: str | None = None
    reason: str | None
    changed_at: datetime


class FindingDetailResponse(FindingSummaryItem):
    description: str | None
    remediation: str | None
    references: list[str]
    cvss_version: str | None
    cvss_vector: str | None
    fingerprint: str
    fingerprint_version: int
    first_scan_job_id: uuid.UUID
    last_scan_job_id: uuid.UUID
    status_changed_by_id: uuid.UUID | None
    # Latest stored excerpt (redacted, bounded) and its hash.
    evidence_excerpt: str | None = None
    evidence_sha256: str | None = None
    correlated_count: int = 0


class FindingPage(BaseModel):
    items: list[FindingSummaryItem]
    total: int
    limit: int
    offset: int


class OccurrencePage(BaseModel):
    items: list[FindingOccurrenceResponse]
    total: int
    limit: int
    offset: int


class FindingStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: FindingStatus
    reason: str | None = Field(default=None, max_length=1000)
    risk_accepted_until: datetime | None = None

    @field_validator("reason")
    @classmethod
    def _clean(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = " ".join(value.split())
        return value or None


class FindingSummaryCounts(BaseModel):
    project_id: uuid.UUID | None
    total: int
    by_status: dict[FindingStatus, int]
    by_severity: dict[Severity, int]
    # Open-or-active findings by severity: what still needs work.
    active_by_severity: dict[Severity, int]
    assets_affected: int
    scanners: dict[str, int]
    last_seen_at: datetime | None
