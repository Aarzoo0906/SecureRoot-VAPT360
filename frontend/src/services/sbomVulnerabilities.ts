/**
 * Project-level SBOM vulnerability analysis API (Phase 2A, checkpoint 2A.4).
 * Mounted by the backend only while the "sbom-vulnerabilities" module is enabled.
 *
 *   GET  /api/v1/sbom/vulnerabilities?project_id=&q=&match_class=&ecosystem=&severity=&source=&sort=&limit=&offset=
 *   GET  /api/v1/sbom/vulnerabilities/{vuln_id}?project_id=
 *   GET  /api/v1/sbom/vulnerabilities/{vuln_id}/findings?project_id=
 *   GET  /api/v1/sbom/components/{identity_key}/vulnerabilities?project_id=
 *   POST /api/v1/sbom/vulnerability-analyses?project_id=
 *   GET  /api/v1/sbom/vulnerability-analyses/latest?project_id=
 *   GET  /api/v1/sbom/vulnerability-intelligence/status
 *   (Phase 2 completion)
 *   GET    /api/v1/sbom/vulnerabilities/{vuln_id}/promotion?project_id=&identity_key=
 *   POST   /api/v1/sbom/vulnerabilities/{vuln_id}/promote?project_id=      analyst/admin
 *   POST   /api/v1/sbom/vulnerabilities/{vuln_id}/links?project_id=        analyst/admin
 *   DELETE /api/v1/sbom/finding-links/{link_id}?project_id=               analyst/admin
 *   GET    /api/v1/sbom/findings/{finding_id}/sbom-links
 *
 * Inputs are validated before any request (utils/sbomVulnerabilities.ts); an
 * invalid value rejects with VulnerabilityInputError and never reaches the API.
 * Source text (summary, details) is plain text and must never be rendered as HTML.
 */
import { request } from "./api.ts";
import { isIdentityKey, isUuid } from "../utils/sbomInventory.ts";
import {
  EXPLOIT_FILTERS, isVulnerabilityId, MATCH_CLASSES, MIN_PROMOTION_REASON, RISK_LEVELS, SEVERITY_FILTERS, SOURCES, VEX_STATE_FILTERS,
  VULN_MAX_LIMIT, VULN_MAX_OFFSET, VULN_MAX_SEARCH_LENGTH, VULN_SORTS, type ExploitFilter, type MatchClass, type RiskLevel,
  type SeverityFilter, type VexStateFilter, type VulnerabilitySort, type VulnerabilitySource,
} from "../utils/sbomVulnerabilities.ts";

const BASE = "/api/v1/sbom";

// ---------------------------------------------------------------- contract (backend schemas.py)

export interface VulnerabilityAnalysis {
  id: string;
  project_id: string;
  status: "queued" | "running" | "completed" | "failed";
  requested_at: string;
  started_at: string | null;
  completed_at: string | null;
  failed_at: string | null;
  error_code: string | null;
  active_document_count: number;
  latest_document_imported_at: string | null;
  catalogue_snapshot_at: string | null;
  catalogue_record_count: number | null;
  component_count: number;
  identified_component_count: number;
  unidentified_component_count: number;
  confirmed_match_count: number;
  probable_match_count: number;
  insufficient_match_count: number;
  no_match_count: number;
}

export interface AnalysisFreshness {
  stale: boolean;
  stale_reasons: string[];
  newer_intelligence: boolean;
  current_document_count: number;
  current_latest_document_imported_at: string | null;
  current_catalogue_snapshot_at: string | null;
  abandoned: boolean;
}

export interface LatestAnalysis {
  analysis: VulnerabilityAnalysis | null;
  latest_completed: VulnerabilityAnalysis | null;
  freshness: AnalysisFreshness | null;
  catalogue_records: number;
  can_analyse: boolean;
}

export interface RiskSummary {
  by_level: Partial<Record<RiskLevel, number>>;
  kev: number;
  epss_elevated: number;
  calculated_only: number;
  unscored: number;
  with_stale_decisions: number;
  linked_to_findings: number;
  kev_data_available: boolean;
  epss_data_available: boolean;
}

export interface VulnerabilitySummary {
  vulnerabilities: number;
  with_confirmed: number;
  probable_only: number;
  insufficient_only: number;
  affected_components: number;
  risk?: RiskSummary | null;
}

export interface RiskOut { level: RiskLevel; score: number | null; provisional: boolean }
export interface ExploitOut { kev: boolean; epss: number | null }
/** Effective VEX status over the vulnerability's components: ANALYST decisions only (never an imported statement). */
export interface VexListOut { effective: string; decided: number; stale: number; conflicting: number; awaiting_review: number; reopened: number }
export interface LinkedFindingsOut { linked: number; open: number }

export interface VulnerabilityListItem {
  canonical_id: string;
  best_match_class: MatchClass;
  component_count: number;
  confirmed: number;
  probable: number;
  insufficient: number;
  sources: VulnerabilitySource[];
  max_cvss_score: number | null;
  severity_score?: number | null;
  severity_origin?: "source" | "calculated" | null;
  max_calculated_score?: number | null;
  severity: "critical" | "high" | "medium" | "low" | "unscored";
  summary: string | null;
  risk?: RiskOut | null;
  exploit?: ExploitOut | null;
  vex?: VexListOut | null;
  findings?: LinkedFindingsOut | null;
}

export interface VulnerabilityPage {
  analysis: VulnerabilityAnalysis | null;
  items: VulnerabilityListItem[];
  total: number;
  limit: number;
  offset: number;
  summary: VulnerabilitySummary | null;
}

export interface VulnerabilityMatch {
  identity_key: string;
  source_record_id: string;
  source: VulnerabilitySource;
  source_id: string;
  canonical_id: string;
  match_class: MatchClass;
  matched_identifier: string | null;
  evaluated_version: string | null;
  /** Installed (binary) version; differs from evaluated_version when a deb advisory names the source package (D-07). */
  component_version?: string | null;
  comparator: string | null;
  matched_range: Record<string, unknown> | null;
  fixed_versions: string[];
  reasons: string[];
  evidence: Record<string, unknown>;
  package_name: string | null;
  package_name_original: string | null;
  ecosystem: string | null;
  purl: string | null;
  cpe: string | null;
  summary: string | null;
}

export interface SourceSeverity {
  kind: string;
  cvss_version: string | null;
  vector: string | null;
  base_score: number | null;
  base_severity: string | null;
  source_label: string | null;
  metric_type: string | null;
  calculated_base_score?: number | null;
  calculation_code?: string | null;
}

/** `trusted`: https on an allow-listed advisory host (backend); anything else is shown as plain text. */
export interface SourceReference { url: string; ref_type: string | null; source_label: string | null; tags: string[]; trusted?: boolean }

export interface SourceAffected {
  ecosystem: string | null;
  package_name: string | null;
  purl: string | null;
  cpe_criteria: string | null;
  ranges: unknown[];
  versions: string[];
  versions_truncated: boolean;
  configuration_ref: string | null;
}

export interface SourceRecord {
  id: string;
  source: VulnerabilitySource;
  source_id: string;
  canonical_id: string;
  status: string;
  vuln_status: string | null;
  source_identifier: string | null;
  schema_version: string | null;
  published_at: string | null;
  modified_at: string;
  withdrawn_at: string | null;
  summary: string | null;
  details: string | null;
  aliases: string[];
  severities: SourceSeverity[];
  references: SourceReference[];
  affected: SourceAffected[];
}

export interface PairRisk {
  canonical_id: string;
  identity_key: string;
  package_name: string | null;
  version: string | null;
  ecosystem: string | null;
  match_class: MatchClass;
  level: RiskLevel;
  score: number | null;
  provisional: boolean;
  complete: boolean;
  severity_score: number | null;
  severity_origin: "source" | "calculated" | null;
  source_score: number | null;
  calculated_score: number | null;
  exploit: string;
  kev: boolean;
  epss: number | null;
  criticality: string | null;
  exposure: string | null;
  criticality_known_worst: string | null;
  exposure_known_worst: string | null;
  effective_vex_status: string | null;
  vex_review_state: string | null;
  unknowns: string[];
  explanation: string;
}

export interface KevEntry { cve_id: string; vendor_project: string | null; product: string | null; vulnerability_name: string | null;
  date_added: string; due_date: string | null; known_ransomware: string | null }
export interface EpssScore { cve_id: string; epss: number; percentile: number; score_date: string }
export interface Exploitation { kev: KevEntry[]; epss: EpssScore[]; kev_data_available: boolean; epss_data_available: boolean }

export interface VulnerabilityDetail {
  canonical_id: string;
  analysis: VulnerabilityAnalysis;
  records: SourceRecord[];
  matches: VulnerabilityMatch[];
  risk?: PairRisk[];
  exploitation?: Exploitation | null;
}

export interface RelatedFinding {
  id: string;
  title: string;
  severity: string;
  status: string;
  asset_id: string;
  scanner: string;
  cve_ids: string[];
  last_seen_at: string;
}

export interface RelatedFindings { canonical_id: string; cve_ids_searched: string[]; items: RelatedFinding[]; limit: number }

export interface ComponentResult {
  identity_key: string;
  identification_status: "identified" | "unidentified";
  identifier_kind: string;
  ecosystem: string | null;
  package_name: string | null;
  package_name_original: string | null;
  evaluated_version: string | null;
  version_source: string | null;
  purl: string | null;
  cpe: string | null;
  reason_code: string | null;
  confirmed_count: number;
  probable_count: number;
  insufficient_count: number;
  no_match_count: number;
}

export interface ComponentVulnerabilities {
  identity_key: string;
  analysis: VulnerabilityAnalysis | null;
  freshness: AnalysisFreshness | null;
  result: ComponentResult | null;
  matches: VulnerabilityMatch[];
  risk?: PairRisk[];
}

// ---------------------------------------------------------------- Finding Management integration (Phase 2 completion)

export interface AssetRef { id: string; name: string; target: string; criticality: string | null; exposure: string | null }
export interface FindingRef { id: string; title: string; severity: string; status: string; asset_id: string; scanner: string }
export interface FindingLink {
  id: string; finding_id: string; asset_id: string; canonical_id: string; identity_key: string; link_kind: "promoted" | "linked";
  match_class: MatchClass | null; purl: string | null; component_version: string | null; reason: string | null;
  analysis_id: string | null; sbom_document_id: string | null; created_by_id: string | null; created_at: string;
  finding: FindingRef | null;
}
export interface VexPair { effective_status: string | null; effective_source: "analyst" | "none"; review_state: string;
  decision_id: string | null; decision_version: number | null; decision_state: string | null }
export interface PromotionEligibility {
  canonical_id: string; identity_key: string; match_class: MatchClass; promotable: boolean; requires_confirmation: boolean;
  blocked_by_vex: boolean; candidate_assets: AssetRef[]; links: FindingLink[]; related_findings: FindingRef[]; vex: VexPair | null;
  cve_ids: string[];
}
export interface PromotionResult { created: boolean; link: FindingLink }
export interface FindingSbomLink {
  link: FindingLink; current_match_class: MatchClass | null; still_matched: boolean; vex: VexPair | null;
  suggestion: { to_status: string; reason: string } | null;
}
export interface FindingSbomLinks { finding_id: string; items: FindingSbomLink[] }

export interface SourceStatus { active: number; withdrawn: number; rejected: number; last_import_at: string | null }

export interface ImportRunSummary {
  status: string; started_at: string; finished_at: string | null; records_seen: number; inserted: number; updated: number;
  unchanged: number; rejected: number;
}
export interface KevStatus {
  active: number; removed: number; latest_date_added: string | null; catalog_version: string | null; last_import_at: string | null;
}
export interface EpssStatus { scores: number; score_date: string | null; model_version: string | null; last_import_at: string | null }

export interface IntelligenceStatus {
  osv: SourceStatus;
  nvd: SourceStatus;
  total_active: number;
  sufficient_for_analysis: boolean;
  live_synchronisation: false;
  /** 2026-12-10 (additive; absent from older servers). */
  kev?: KevStatus;
  epss?: EpssStatus;
  latest_runs?: Partial<Record<"osv" | "nvd" | "kev" | "epss", ImportRunSummary>>;
}

// ---------------------------------------------------------------- validation

export class VulnerabilityInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VulnerabilityInputError";
  }
}

function check(condition: boolean, message: string): void {
  if (!condition) throw new VulnerabilityInputError(message);
}

function guard<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return fn();
  } catch (error) {
    return Promise.reject(error);
  }
}

const vulnPath = (vulnId: string, suffix = "") => {
  check(isVulnerabilityId(vulnId), "invalid vulnerability id");
  return `${BASE}/vulnerabilities/${encodeURIComponent(vulnId)}${suffix}`;
};

export interface VulnerabilityListParams {
  projectId: string;
  q?: string | null;
  matchClass?: MatchClass | null;
  ecosystem?: string | null;
  severity?: SeverityFilter | null;
  source?: VulnerabilitySource | null;
  risk?: RiskLevel | null;
  exploited?: ExploitFilter | null;
  vexState?: VexStateFilter | null;
  sort?: VulnerabilitySort;
  limit?: number;
  offset?: number;
  /** Phase 3: only the components of one SBOM document of the project (e.g. one container image). */
  documentId?: string | null;
}

// ---------------------------------------------------------------- requests

export function listSbomVulnerabilities(p: VulnerabilityListParams, signal?: AbortSignal): Promise<VulnerabilityPage> {
  return guard(() => {
    const { projectId, q, matchClass, ecosystem, severity, source, risk, exploited, vexState, sort = "severity", limit = 50, offset = 0, documentId } = p;
    check(documentId == null || isUuid(documentId), "invalid document id");
    check(risk == null || (RISK_LEVELS as readonly string[]).includes(risk), "invalid risk level");
    check(exploited == null || (EXPLOIT_FILTERS as readonly string[]).includes(exploited), "invalid exploitation filter");
    check(vexState == null || (VEX_STATE_FILTERS as readonly string[]).includes(vexState), "invalid VEX state");
    check(isUuid(projectId), "invalid project id");
    check(q == null || (q.trim().length > 0 && q.length <= VULN_MAX_SEARCH_LENGTH), "invalid search");
    check(matchClass == null || (MATCH_CLASSES as readonly string[]).includes(matchClass), "invalid match class");
    check(severity == null || (SEVERITY_FILTERS as readonly string[]).includes(severity), "invalid severity");
    check(source == null || (SOURCES as readonly string[]).includes(source), "invalid source");
    check(ecosystem == null || (ecosystem.length > 0 && ecosystem.length <= 100), "invalid ecosystem");
    check((VULN_SORTS as readonly string[]).includes(sort), "invalid sort");
    check(Number.isInteger(limit) && limit >= 1 && limit <= VULN_MAX_LIMIT, "invalid limit");
    check(Number.isInteger(offset) && offset >= 0 && offset <= VULN_MAX_OFFSET, "invalid offset");
    return request<VulnerabilityPage>(`${BASE}/vulnerabilities`, {
      signal, query: { project_id: projectId, q: q?.trim() || undefined, match_class: matchClass ?? undefined,
                       ecosystem: ecosystem ?? undefined, severity: severity ?? undefined, source: source ?? undefined,
                       risk_level: risk ?? undefined, exploited: exploited ?? undefined, vex_state: vexState ?? undefined,
                       sort, limit, offset, document_id: documentId ?? undefined },
    });
  });
}

export function getSbomVulnerability(vulnId: string, projectId: string, signal?: AbortSignal): Promise<VulnerabilityDetail> {
  return guard(() => {
    const path = vulnPath(vulnId);
    check(isUuid(projectId), "invalid project id");
    return request<VulnerabilityDetail>(path, { signal, query: { project_id: projectId } });
  });
}

export function getRelatedFindings(vulnId: string, projectId: string, signal?: AbortSignal): Promise<RelatedFindings> {
  return guard(() => {
    const path = vulnPath(vulnId, "/findings");
    check(isUuid(projectId), "invalid project id");
    return request<RelatedFindings>(path, { signal, query: { project_id: projectId } });
  });
}

export function getComponentVulnerabilities(identityKey: string, projectId: string, signal?: AbortSignal): Promise<ComponentVulnerabilities> {
  return guard(() => {
    check(isIdentityKey(identityKey), "invalid component identity key");
    check(isUuid(projectId), "invalid project id");
    return request<ComponentVulnerabilities>(`${BASE}/components/${encodeURIComponent(identityKey)}/vulnerabilities`,
                                             { signal, query: { project_id: projectId } });
  });
}

export function startVulnerabilityAnalysis(projectId: string): Promise<{ analysis: VulnerabilityAnalysis }> {
  return guard(() => {
    check(isUuid(projectId), "invalid project id");
    return request<{ analysis: VulnerabilityAnalysis }>(`${BASE}/vulnerability-analyses`, { method: "POST", query: { project_id: projectId } });
  });
}

export function getLatestAnalysis(projectId: string, signal?: AbortSignal): Promise<LatestAnalysis> {
  return guard(() => {
    check(isUuid(projectId), "invalid project id");
    return request<LatestAnalysis>(`${BASE}/vulnerability-analyses/latest`, { signal, query: { project_id: projectId } });
  });
}

export function getIntelligenceStatus(signal?: AbortSignal): Promise<IntelligenceStatus> {
  return request<IntelligenceStatus>(`${BASE}/vulnerability-intelligence/status`, { signal });
}

// ---------------------------------------------------------------- Finding Management integration (Phase 2 completion)

export function getPromotionEligibility(vulnId: string, projectId: string, identityKey: string, signal?: AbortSignal): Promise<PromotionEligibility> {
  return guard(() => {
    const path = vulnPath(vulnId, "/promotion");
    check(isUuid(projectId), "invalid project id");
    check(isIdentityKey(identityKey), "invalid component identity key");
    return request<PromotionEligibility>(path, { signal, query: { project_id: projectId, identity_key: identityKey } });
  });
}

export interface PromoteInput {
  identityKey: string;
  assetId?: string | null;
  reason?: string | null;
  confirmUncertain?: boolean;
  allowRelated?: boolean;
}

export function promoteVulnerability(vulnId: string, projectId: string, input: PromoteInput): Promise<PromotionResult> {
  return guard(() => {
    const path = vulnPath(vulnId, "/promote");
    check(isUuid(projectId), "invalid project id");
    check(isIdentityKey(input.identityKey), "invalid component identity key");
    check(input.assetId == null || isUuid(input.assetId), "invalid asset id");
    const reason = input.reason?.trim() || null;
    check(reason === null || (reason.length >= MIN_PROMOTION_REASON && reason.length <= 1000), "invalid reason");
    return request<PromotionResult>(path, { method: "POST", query: { project_id: projectId }, body: {
      identity_key: input.identityKey, asset_id: input.assetId ?? null, reason, confirm_uncertain: Boolean(input.confirmUncertain),
      allow_related: Boolean(input.allowRelated) } });
  });
}

export function linkFinding(vulnId: string, projectId: string, identityKey: string, findingId: string, reason?: string | null): Promise<FindingLink> {
  return guard(() => {
    const path = vulnPath(vulnId, "/links");
    check(isUuid(projectId) && isUuid(findingId), "invalid id");
    check(isIdentityKey(identityKey), "invalid component identity key");
    const text = reason?.trim() || null;
    check(text === null || (text.length >= MIN_PROMOTION_REASON && text.length <= 1000), "invalid reason");
    return request<FindingLink>(path, { method: "POST", query: { project_id: projectId },
                                        body: { identity_key: identityKey, finding_id: findingId, reason: text } });
  });
}

export function unlinkFinding(linkId: string, projectId: string): Promise<void> {
  return guard(() => {
    check(isUuid(linkId) && isUuid(projectId), "invalid id");
    return request<void>(`${BASE}/finding-links/${encodeURIComponent(linkId)}`, { method: "DELETE", query: { project_id: projectId } });
  });
}

export function getFindingSbomLinks(findingId: string, signal?: AbortSignal): Promise<FindingSbomLinks> {
  return guard(() => {
    check(isUuid(findingId), "invalid finding id");
    return request<FindingSbomLinks>(`${BASE}/findings/${encodeURIComponent(findingId)}/sbom-links`, { signal });
  });
}
