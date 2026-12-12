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
    # Listed (2026-12-12) so the project attack-path map can read entry vector and impact without one request per finding.
    cvss_vector: str | None = None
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
    # When and by which job the latest excerpt was recorded (Day 24).
    evidence_seen_at: datetime | None = None
    evidence_scan_job_id: uuid.UUID | None = None
    correlated_count: int = 0
    # Day 24 review context.
    project_name: str | None = None
    comment_count: int = 0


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
    # Optimistic concurrency (Day 24): the status the analyst was looking at.
    # If someone else changed it meanwhile the request is refused with 409
    # instead of being applied on top of a state the analyst never saw.
    expected_status: FindingStatus | None = None

    @field_validator("reason")
    @classmethod
    def _clean(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = " ".join(value.split())
        return value or None


class FindingCommentCreate(BaseModel):
    """Raw text; normalised, validated (1-4000 chars) and redacted by the
    service. The transport bound is looser so the service gives the message."""

    model_config = ConfigDict(extra="forbid")

    body: str = Field(max_length=8000)


class FindingCommentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_id: uuid.UUID
    author_id: uuid.UUID | None
    author_email: str | None = None
    author_name: str | None = None
    body: str
    created_at: datetime
    # Only meaningful on the create response: secrets were removed from the text.
    redacted: bool = False


class FindingCommentPage(BaseModel):
    items: list[FindingCommentResponse]
    total: int
    limit: int
    offset: int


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


class FindingBulkStatusUpdate(BaseModel):
    """Bulk triage (2026-11-23): one status for up to 200 findings."""
    model_config = ConfigDict(extra="forbid")

    finding_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)
    status: FindingStatus
    reason: str | None = Field(default=None, max_length=1000)
    risk_accepted_until: datetime | None = None

    @field_validator("finding_ids")
    @classmethod
    def _unique(cls, value: list[uuid.UUID]) -> list[uuid.UUID]:
        return list(dict.fromkeys(value))

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str | None) -> str | None:
        return FindingStatusUpdate._clean(value)


class FindingBulkItem(BaseModel):
    id: uuid.UUID
    ok: bool
    changed: bool = False
    error: str | None = None


class FindingBulkStatusResult(BaseModel):
    results: list[FindingBulkItem]
    changed: int
    failed: int
