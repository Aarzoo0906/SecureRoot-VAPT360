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
 *
 * Inputs are validated before any request (utils/sbomVulnerabilities.ts); an
 * invalid value rejects with VulnerabilityInputError and never reaches the API.
 * Source text (summary, details) is plain text and must never be rendered as HTML.
 */
import { request } from "./api.ts";
import { isIdentityKey, isUuid } from "../utils/sbomInventory.ts";
import {
  isVulnerabilityId, MATCH_CLASSES, SEVERITY_FILTERS, SOURCES, VULN_MAX_LIMIT, VULN_MAX_OFFSET, VULN_MAX_SEARCH_LENGTH,
  VULN_SORTS, type MatchClass, type SeverityFilter, type VulnerabilitySort, type VulnerabilitySource,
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

export interface VulnerabilitySummary {
  vulnerabilities: number;
  with_confirmed: number;
  probable_only: number;
  insufficient_only: number;
  affected_components: number;
}

export interface VulnerabilityListItem {
  canonical_id: string;
  best_match_class: MatchClass;
  component_count: number;
  confirmed: number;
  probable: number;
  insufficient: number;
  sources: VulnerabilitySource[];
  max_cvss_score: number | null;
  severity: "critical" | "high" | "medium" | "low" | "unscored";
  summary: string | null;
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
}

export interface SourceReference { url: string; ref_type: string | null; source_label: string | null; tags: string[] }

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

export interface VulnerabilityDetail {
  canonical_id: string;
  analysis: VulnerabilityAnalysis;
  records: SourceRecord[];
  matches: VulnerabilityMatch[];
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
}

export interface SourceStatus { active: number; withdrawn: number; rejected: number; last_import_at: string | null }

export interface IntelligenceStatus {
  osv: SourceStatus;
  nvd: SourceStatus;
  total_active: number;
  sufficient_for_analysis: boolean;
  live_synchronisation: false;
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
  sort?: VulnerabilitySort;
  limit?: number;
  offset?: number;
}

// ---------------------------------------------------------------- requests

export function listSbomVulnerabilities(p: VulnerabilityListParams, signal?: AbortSignal): Promise<VulnerabilityPage> {
  return guard(() => {
    const { projectId, q, matchClass, ecosystem, severity, source, sort = "severity", limit = 50, offset = 0 } = p;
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
                       sort, limit, offset },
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
