"""Response models for project-level SBOM vulnerability analysis (checkpoint 2A.4).

Text from vulnerability sources (summary, details) is returned as PLAIN TEXT;
clients must never render it as HTML. No connection details, file paths or
raw source records are ever part of a response.
"""
from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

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


RiskLevel = Literal["critical", "high", "medium", "low", "undetermined", "not_affected", "fixed"]
SeverityBand = Literal["critical", "high", "medium", "low", "unscored"]


class RiskSummary(BaseModel):
    """Phase 2 completion: vulnerabilities per contextual risk level and exploitation counts (whole project)."""
    by_level: dict[str, int]
    kev: int
    epss_elevated: int
    calculated_only: int                     # scored only from a vector calculation (no source score)
    unscored: int
    with_stale_decisions: int
    linked_to_findings: int
    kev_data_available: bool
    epss_data_available: bool


class VulnerabilitySummary(BaseModel):
    vulnerabilities: int
    with_confirmed: int
    probable_only: int
    insufficient_only: int
    affected_components: int
    risk: RiskSummary | None = None


class RiskOut(BaseModel):
    """Contextual risk of the riskiest pair (risk.py). `score` only when complete; never a guess."""
    level: RiskLevel
    score: int | None
    provisional: bool


class ExploitOut(BaseModel):
    kev: bool                                # in the CISA KEV catalogue (imported file, not removed)
    epss: float | None                       # highest FIRST EPSS probability of the CVE ids (imported file)


class VexListOut(BaseModel):
    """Effective VEX status (ANALYST decisions only) over the vulnerability's components. 'none': no current decision;
    'mixed': components have different effective statuses. Imported statements never appear here as decisions."""
    effective: str
    decided: int
    stale: int
    conflicting: int
    awaiting_review: int
    reopened: int


class LinkedFindingsOut(BaseModel):
    linked: int
    open: int


class VulnerabilityListItem(BaseModel):
    canonical_id: str
    best_match_class: MatchClassValue
    component_count: int
    confirmed: int
    probable: int
    insufficient: int
    sources: list[str]
    max_cvss_score: float | None            # highest base score a SOURCE supplied (unchanged meaning)
    # Phase 2 completion: the score the band is based on - the source score, else one calculated from a vector.
    severity_score: float | None = None
    severity_origin: Literal["source", "calculated"] | None = None
    max_calculated_score: float | None = None
    severity: SeverityBand
    summary: str | None
    risk: RiskOut | None = None
    exploit: ExploitOut | None = None
    vex: VexListOut | None = None            # None while the VEX module is disabled
    findings: LinkedFindingsOut | None = None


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
    # the installed (binary) version: differs from evaluated_version when a deb advisory names the source package (D-07)
    component_version: str | None = None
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
    base_score: float | None                 # as the source supplied it
    base_severity: str | None
    source_label: str | None
    metric_type: str | None
    calculated_base_score: float | None = None   # Phase 2 completion: calculated from `vector` (never replaces base_score)
    calculation_code: str | None = None


class ReferenceOut(BaseModel):
    url: str
    ref_type: str | None
    source_label: str | None
    tags: list[str]
    # Phase 2 completion (hardening): True only for https links to an allow-listed advisory host; the UI renders
    # other references as plain text. The server never fetches any reference.
    trusted: bool = False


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


class PairRiskOut(BaseModel):
    """Contextual risk of one component for this vulnerability, with every input kept separate and an explanation."""
    canonical_id: str
    identity_key: str
    package_name: str | None
    version: str | None
    ecosystem: str | None
    match_class: MatchClassValue
    level: RiskLevel
    score: int | None
    provisional: bool
    complete: bool
    severity_score: float | None
    severity_origin: Literal["source", "calculated"] | None
    source_score: float | None
    calculated_score: float | None
    exploit: str
    kev: bool
    epss: float | None
    criticality: str | None
    exposure: str | None
    criticality_known_worst: str | None
    exposure_known_worst: str | None
    effective_vex_status: str | None
    vex_review_state: str | None
    unknowns: list[str]
    explanation: str


class KevOut(BaseModel):
    cve_id: str
    vendor_project: str | None
    product: str | None
    vulnerability_name: str | None
    date_added: date
    due_date: date | None
    known_ransomware: str | None


class EpssOut(BaseModel):
    cve_id: str
    epss: float
    percentile: float
    score_date: date


class ExploitationOut(BaseModel):
    kev: list[KevOut]
    epss: list[EpssOut]
    kev_data_available: bool
    epss_data_available: bool


class VulnerabilityDetail(BaseModel):
    canonical_id: str
    analysis: AnalysisOut
    records: list[SourceRecordOut]
    matches: list[MatchOut]
    risk: list[PairRiskOut] = []
    exploitation: ExploitationOut | None = None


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
    risk: list[PairRiskOut] = []


class SourceStatus(BaseModel):
    active: int
    withdrawn: int
    rejected: int
    last_import_at: datetime | None


class ImportRunSummary(BaseModel):
    """The latest import run of a source (any status). No file name or path."""
    status: str
    started_at: datetime
    finished_at: datetime | None
    records_seen: int
    inserted: int
    updated: int
    unchanged: int
    rejected: int


class KevStatus(BaseModel):
    active: int = 0
    removed: int = 0
    latest_date_added: date | None = None
    catalog_version: str | None = None
    last_import_at: datetime | None = None


class EpssStatus(BaseModel):
    scores: int = 0
    score_date: date | None = None
    model_version: str | None = None
    last_import_at: datetime | None = None


class IntelligenceStatus(BaseModel):
    osv: SourceStatus
    nvd: SourceStatus
    total_active: int
    sufficient_for_analysis: bool
    live_synchronisation: Literal[False] = False
    # 2026-12-10 (additive): exploitation intelligence and the latest run of every source, including failures.
    kev: KevStatus = KevStatus()
    epss: EpssStatus = EpssStatus()
    latest_runs: dict[str, ImportRunSummary] = {}


class AnalysisAccepted(BaseModel):
    analysis: AnalysisOut


# ---------------------------------------------------------------- Finding Management integration (Phase 2 completion, C)

IdentityKeyStr = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class PromoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identity_key: IdentityKeyStr
    asset_id: uuid.UUID | None = None
    reason: str | None = Field(default=None, max_length=1000)
    confirm_uncertain: bool = False          # required (with a reason) for probable / insufficient matches
    allow_related: bool = False              # create a separate finding although a related one exists on the asset


class LinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identity_key: IdentityKeyStr
    finding_id: uuid.UUID
    reason: str | None = Field(default=None, max_length=1000)


class AssetRef(_Model):
    id: uuid.UUID
    name: str
    target: str
    criticality: str | None = None
    exposure: str | None = None


class FindingRef(_Model):
    id: uuid.UUID
    title: str
    severity: str
    status: str
    asset_id: uuid.UUID
    scanner: str


class FindingLinkOut(BaseModel):
    id: uuid.UUID
    finding_id: uuid.UUID
    asset_id: uuid.UUID
    canonical_id: str
    identity_key: str
    link_kind: Literal["promoted", "linked"]
    match_class: MatchClassValue | None
    purl: str | None
    component_version: str | None
    reason: str | None
    analysis_id: uuid.UUID | None
    sbom_document_id: uuid.UUID | None
    created_by_id: uuid.UUID | None
    created_at: datetime
    finding: FindingRef | None = None


class VexPairOut(BaseModel):
    effective_status: str | None             # ANALYST decision only
    effective_source: Literal["analyst", "none"]
    review_state: str
    decision_id: uuid.UUID | None
    decision_version: int | None
    decision_state: str | None


class PromotionEligibility(BaseModel):
    canonical_id: str
    identity_key: str
    match_class: MatchClassValue
    promotable: bool                         # confirmed and not blocked by an analyst VEX decision
    requires_confirmation: bool              # probable / insufficient, or severity undetermined: confirmation + reason needed
    blocked_by_vex: bool
    # P1-6 A: no usable CVSS score (e.g. a CVSS v4.0 vector without a source score); the finding would carry a
    # placeholder severity flagged as undetermined, so explicit confirmation and a reason are required.
    severity_undetermined: bool = False
    severity_undetermined_reason: str | None = None
    candidate_assets: list[AssetRef]
    links: list[FindingLinkOut]
    related_findings: list[FindingRef]
    vex: VexPairOut | None
    cve_ids: list[str]


class PromotionResult(BaseModel):
    created: bool                            # false: the pair was already promoted/linked (idempotent)
    link: FindingLinkOut


class FindingSuggestion(BaseModel):
    to_status: str
    reason: str


class FindingSbomLink(BaseModel):
    link: FindingLinkOut
    current_match_class: MatchClassValue | None
    still_matched: bool
    vex: VexPairOut | None
    suggestion: FindingSuggestion | None     # shown only; applied through the normal finding status workflow


class FindingSbomLinks(BaseModel):
    finding_id: uuid.UUID
    items: list[FindingSbomLink]
