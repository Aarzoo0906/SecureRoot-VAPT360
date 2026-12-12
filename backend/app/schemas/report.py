"""PDF report request and scope-preview schemas (Day 25).

The report configuration is a validated request payload, not a stored
record: nothing about a report is persisted except an audit event. Every
option here is one the backend can apply exactly; unknown keys are refused.
"""
from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import ACTIVE_SCAN_MODULES, FindingStatus, ScanModule, Severity

# Report categories: the four scanning modules plus the software supply chain (promoted SBOM findings).
REPORT_CATEGORIES: tuple[ScanModule, ...] = (*ACTIVE_SCAN_MODULES, ScanModule.SBOM)

MAX_REPORT_ASSETS = 200

Classification = Literal["Confidential", "Restricted", "Internal"]


def _unique(values: list) -> list:
    seen: list = []
    for v in values:
        if v not in seen:
            seen.append(v)
    return seen


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severities: list[Severity] = Field(default_factory=lambda: list(Severity), min_length=1, max_length=5)
    statuses: list[FindingStatus] = Field(default_factory=lambda: list(FindingStatus), min_length=1, max_length=6)
    # Restrict to these assets; each must belong to the project (checked by the
    # service, never trusted). None = every asset in the project.
    asset_ids: list[uuid.UUID] | None = Field(default=None, min_length=1, max_length=MAX_REPORT_ASSETS)
    # Detection window: findings first detected on/before `detected_to` and
    # last detected on/after `detected_from` (i.e. present in the window).
    detected_from: date | None = None
    detected_to: date | None = None
    # Assessment categories (2026-11-23): only findings from these modules'
    # scanners (and only their scan jobs). None = every category.
    # 2026-12-10: "sbom" (software supply chain: SBOM / container image vulnerabilities promoted to Finding
    # Management, scanner "sbom-analysis") is a category of its own, so unticking web or api no longer silently
    # drops promoted SBOM findings; they are excluded only when "sbom" itself is not selected.
    modules: list[ScanModule] | None = Field(default=None, min_length=1, max_length=len(REPORT_CATEGORIES))
    include_evidence: bool = True
    include_comments: bool = True
    include_status_history: bool = True
    # 2026-12-12: indicative mapping of findings to testing frameworks and compliance controls (by CWE, from the
    # reviewed data file; never an audit opinion). `frameworks` restricts which are shown; None = all of them.
    include_framework_mapping: bool = True
    frameworks: list[str] | None = Field(default=None, min_length=1, max_length=40)
    classification: Classification = "Confidential"

    @field_validator("severities", "statuses", "asset_ids", "modules", "frameworks")
    @classmethod
    def _dedupe(cls, value):
        return _unique(value) if value is not None else None

    @field_validator("modules")
    @classmethod
    def _active_modules(cls, value):
        if value is not None and any(m not in REPORT_CATEGORIES for m in value):
            raise ValueError("modules must be among web, api, mobile, network, sbom")
        return value

    @field_validator("frameworks")
    @classmethod
    def _known_frameworks(cls, value):
        if value is not None:
            from app.reports import frameworks as framework_data
            known = set(framework_data.selectable_keys())
            if any(k not in known for k in value):
                raise ValueError("frameworks must be keys from the framework catalogue")
        return value

    @model_validator(mode="after")
    def _window(self) -> "ReportRequest":
        if self.detected_from and self.detected_to and self.detected_from > self.detected_to:
            raise ValueError("detected_from must be on or before detected_to")
        return self


class FrameworkCatalogueEntry(BaseModel):
    """One framework the report's indicative mapping can show (2026-12-12)."""

    key: str
    name: str
    group: Literal["taxonomy", "methodology", "security", "compliance"]


class SupplyChainPreview(BaseModel):
    """Vulnerability intelligence a report will include (2026-12-10). Informational: these are SBOM / container image
    vulnerability matches, NOT formal findings, and are listed independently of Finding Management."""

    sbom_documents: int
    container_images: int
    components: int
    sbom_vulnerability_matches: int
    container_vulnerability_matches: int
    combined_records: int          # sum of the two record sets, not a count of unique vulnerabilities
    analysis_available: bool
    severity_filter_applies: bool  # True: the PDF lists only records in the selected severity bands


class ReportScopePreview(BaseModel):
    """What a report with these options would contain. Counts only."""

    project_id: uuid.UUID
    project_name: str
    client_name: str
    finding_count: int
    max_findings: int
    too_large: bool
    by_severity: dict[Severity, int]
    by_status: dict[FindingStatus, int]
    assets_in_project: int
    assets_selected: int
    assets_in_authorized_scope: int
    assets_assessed: int
    completed_scan_jobs: int
    scan_period_start: datetime | None
    scan_period_end: datetime | None
    # Phase 3 (2026-12-10): findings matching every other option but outside the selected categories (0 = none).
    excluded_by_category: int = 0
    # None when the software supply chain category is not selected.
    supply_chain: SupplyChainPreview | None = None


class ReportRecord(BaseModel):
    """A stored report (2026-11-23). Never contains the PDF bytes or a path."""
    id: uuid.UUID
    reference: str
    project_id: uuid.UUID
    report_type: str
    status: str
    title: str
    filename: str
    generated_by_id: uuid.UUID | None
    generated_at: datetime
    finding_count: int
    size_bytes: int
    sha256: str
    expires_at: datetime | None
    parameters: dict
