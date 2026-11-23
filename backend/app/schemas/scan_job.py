import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import FindingStatus, ScanModule, ScanStatus, Severity


class ScanJobCreate(BaseModel):
    """Body for POST /projects/{project_id}/scan-jobs.

    Only the asset, the profile and optional overrides are accepted. Status,
    queue data, worker, timestamps, requester and the authorization that
    permits the job are all determined server-side (extra="forbid")."""

    model_config = ConfigDict(extra="forbid")

    asset_id: uuid.UUID
    profile_id: uuid.UUID
    # Validated against the profile's module schema after merging.
    config_overrides: dict[str, Any] | None = None
    # Day 2 mobile: the uploaded APK a mobsf-static job analyses. Required for
    # that profile, refused for every other one.
    artifact_id: uuid.UUID | None = None

    @field_validator("config_overrides")
    @classmethod
    def _overrides_shape(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if len(value) > 20:
            raise ValueError("config_overrides may contain at most 20 keys")
        return value


class ScanJobCancel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)

    @field_validator("reason")
    @classmethod
    def _clean(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return " ".join(value.split()) or None


class ScanJobResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    asset_id: uuid.UUID
    profile_id: uuid.UUID | None
    module: ScanModule
    scanner: str
    status: ScanStatus
    config: dict[str, Any]
    requested_by_id: uuid.UUID | None
    authorization_id: uuid.UUID | None
    scope_approval_id: uuid.UUID | None
    queue_reference: str | None
    worker_id: str | None
    queued_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    cancelled_at: datetime | None
    cancelled_by_id: uuid.UUID | None
    error_message: str | None
    artifact_id: uuid.UUID | None = None
    # Final sprint Day 1: what happened (succeeded, partial, timed_out,
    # target_unreachable, scope_rejected, cancelled, ...); null while running.
    outcome: str | None = None
    cancel_requested_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    # Day 26 history enrichment (recorded facts only). `finding_count` is the
    # job's finding occurrences and is null unless the job completed.
    finding_count: int | None = None
    requested_by_name: str | None = None
    profile_key: str | None = None
    profile_name: str | None = None


ComparisonCategory = Literal["new", "reopened", "persisting", "severity_increased", "severity_decreased",
                             "unchanged", "no_longer_observed"]


class ComparisonJobSummary(BaseModel):
    id: uuid.UUID
    status: ScanStatus
    scanner: str
    module: ScanModule
    profile_id: uuid.UUID | None
    profile_name: str | None
    queued_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    finding_count: int
    scanner_version: str | None


class ComparisonItem(BaseModel):
    finding_id: uuid.UUID
    category: Literal["new", "reopened", "severity_increased", "severity_decreased", "unchanged", "no_longer_observed"]
    title: str | None
    location: str | None
    rule: str | None
    fingerprint: str
    baseline_severity: Severity | None
    target_severity: Severity | None
    current_status: FindingStatus
    current_severity: Severity
    first_seen_at: datetime
    last_seen_at: datetime
    previously_seen: bool
    # Set only when an analyst closed the finding (resolved, accepted risk,
    # false positive); "no longer observed" alone is never a verdict.
    analyst_verdict: str | None


class ScanComparison(BaseModel):
    project_id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str | None
    asset_target: str | None
    target_job: ComparisonJobSummary
    baseline_job: ComparisonJobSummary
    counts: dict[str, int]
    warnings: list[str]
    category: ComparisonCategory | None
    items: list[ComparisonItem]
    total: int
    limit: int
    offset: int
