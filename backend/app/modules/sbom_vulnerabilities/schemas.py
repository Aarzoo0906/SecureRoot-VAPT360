"""Response models for project-level SBOM vulnerability analysis (checkpoint 2A.4).

Text from vulnerability sources (summary, details) is returned as PLAIN TEXT;
clients must never render it as HTML. No connection details, file paths or
raw source records are ever part of a response.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

MatchClassValue = Literal["confirmed", "probable", "insufficient_information"]


class _Model(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class AnalysisOut(_Model):
    id: uuid.UUID
    project_id: uuid.UUID
    status: Literal["queued", "running", "completed", "failed"]
    requested_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    failed_at: datetime | None
    error_code: str | None
    active_document_count: int
    latest_document_imported_at: datetime | None
    catalogue_snapshot_at: datetime | None
    catalogue_record_count: int | None
    component_count: int
    identified_component_count: int
    unidentified_component_count: int
    confirmed_match_count: int
    probable_match_count: int
    insufficient_match_count: int
    no_match_count: int


class FreshnessOut(BaseModel):
    stale: bool
    stale_reasons: list[str]
    newer_intelligence: bool
    current_document_count: int
    current_latest_document_imported_at: datetime | None
    current_catalogue_snapshot_at: datetime | None
    abandoned: bool                         # a queued/running analysis older than 30 minutes


class LatestAnalysisResponse(BaseModel):
    analysis: AnalysisOut | None
    latest_completed: AnalysisOut | None
    freshness: FreshnessOut | None
    catalogue_records: int
    can_analyse: bool                       # active SBOM components and an imported catalogue exist


class VulnerabilitySummary(BaseModel):
    vulnerabilities: int
    with_confirmed: int
    probable_only: int
    insufficient_only: int
    affected_components: int


class VulnerabilityListItem(BaseModel):
    canonical_id: str
    best_match_class: MatchClassValue
    component_count: int
    confirmed: int
    probable: int
    insufficient: int
    sources: list[str]
    max_cvss_score: float | None            # highest base score a source supplied (never computed)
    severity: Literal["critical", "high", "medium", "low", "unscored"]
    summary: str | None


class VulnerabilityPage(BaseModel):
    analysis: AnalysisOut | None
    items: list[VulnerabilityListItem]
    total: int
    limit: int
    offset: int
    summary: VulnerabilitySummary | None


class MatchOut(BaseModel):
    identity_key: str
    source_record_id: uuid.UUID
    source: Literal["osv", "nvd"]
    source_id: str
    canonical_id: str
    match_class: MatchClassValue
    matched_identifier: str | None
    evaluated_version: str | None
    comparator: str | None
    matched_range: dict[str, Any] | None
    fixed_versions: list[str]               # OSV `fixed` events only; NVD never states a fix
    reasons: list[str]
    evidence: dict[str, Any]
    package_name: str | None
    package_name_original: str | None
    ecosystem: str | None
    purl: str | None
    cpe: str | None
    summary: str | None


class SeverityOut(BaseModel):
    kind: str
    cvss_version: str | None
    vector: str | None
    base_score: float | None
    base_severity: str | None
    source_label: str | None
    metric_type: str | None


class ReferenceOut(BaseModel):
    url: str
    ref_type: str | None
    source_label: str | None
    tags: list[str]


class AffectedOut(BaseModel):
    ecosystem: str | None
    package_name: str | None
    purl: str | None
    cpe_criteria: str | None
    ranges: list[Any]
    versions: list[str]
    versions_truncated: bool
    configuration_ref: str | None


class SourceRecordOut(BaseModel):
    id: uuid.UUID
    source: Literal["osv", "nvd"]
    source_id: str
    canonical_id: str
    status: str
    vuln_status: str | None
    source_identifier: str | None
    schema_version: str | None
    published_at: datetime | None
    modified_at: datetime
    withdrawn_at: datetime | None
    summary: str | None
    details: str | None
    aliases: list[str]
    severities: list[SeverityOut]
    references: list[ReferenceOut]
    affected: list[AffectedOut]


class VulnerabilityDetail(BaseModel):
    canonical_id: str
    analysis: AnalysisOut
    records: list[SourceRecordOut]
    matches: list[MatchOut]


class RelatedFinding(_Model):
    id: uuid.UUID
    title: str
    severity: str
    status: str
    asset_id: uuid.UUID
    scanner: str
    cve_ids: list[str]
    last_seen_at: datetime


class RelatedFindings(BaseModel):
    canonical_id: str
    cve_ids_searched: list[str]
    items: list[RelatedFinding]
    limit: int


class ComponentResultOut(_Model):
    identity_key: str
    identification_status: Literal["identified", "unidentified"]
    identifier_kind: str
    ecosystem: str | None
    package_name: str | None
    package_name_original: str | None
    evaluated_version: str | None
    version_source: str | None
    purl: str | None
    cpe: str | None
    reason_code: str | None
    confirmed_count: int
    probable_count: int
    insufficient_count: int
    no_match_count: int


class ComponentVulnerabilities(BaseModel):
    identity_key: str
    analysis: AnalysisOut | None
    freshness: FreshnessOut | None
    result: ComponentResultOut | None
    matches: list[MatchOut]


class SourceStatus(BaseModel):
    active: int
    withdrawn: int
    rejected: int
    last_import_at: datetime | None


class IntelligenceStatus(BaseModel):
    osv: SourceStatus
    nvd: SourceStatus
    total_active: int
    sufficient_for_analysis: bool
    live_synchronisation: Literal[False] = False


class AnalysisAccepted(BaseModel):
    analysis: AnalysisOut
