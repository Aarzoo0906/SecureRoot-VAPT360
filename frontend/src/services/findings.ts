/** Typed client for /api/v1/findings. Shapes mirror backend/app/schemas/finding.py. */
import { request, type Page } from "./api.ts";

export type ApiSeverity = "critical" | "high" | "medium" | "low" | "informational";
export type ApiFindingStatus =
  | "open"
  | "confirmed"
  | "in_progress"
  | "resolved"
  | "accepted_risk"
  | "false_positive";

export const SEVERITIES: ApiSeverity[] = ["critical", "high", "medium", "low", "informational"];
export const STATUSES: ApiFindingStatus[] = ["open", "confirmed", "in_progress", "resolved", "accepted_risk", "false_positive"];

/** Assessment category filter (`module` on GET /findings; the backend maps it to that module's scanners). */
export type FindingModule = "web" | "api" | "mobile" | "network";
export const FINDING_MODULES: FindingModule[] = ["web", "api", "mobile", "network"];

export interface FindingAsset {
  id: string;
  name: string;
  asset_type: string;
  target: string;
}

export interface FindingSummaryItem {
  id: string;
  project_id: string;
  asset_id: string;
  asset: FindingAsset;
  title: string;
  severity: ApiSeverity;
  severity_source: string;
  scanner_severity: string | null;
  confidence: string;
  status: ApiFindingStatus;
  scanner: string;
  scanner_reference: string | null;
  location: string | null;
  cwe_id: string | null;
  cve_ids: string[];
  cvss_score: string | number | null;
  /** In list rows since 2026-12-12; absent from older servers. */
  cvss_vector?: string | null;
  correlation_key: string | null;
  first_seen_at: string;
  last_seen_at: string;
  occurrence_count: number;
  reopened_count: number;
  status_changed_at: string | null;
  resolved_at: string | null;
  risk_accepted_until: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingDetail extends FindingSummaryItem {
  description: string | null;
  remediation: string | null;
  references: string[];
  cvss_version: string | null;
  cvss_vector: string | null;
  fingerprint: string;
  fingerprint_version: number;
  first_scan_job_id: string;
  last_scan_job_id: string;
  status_changed_by_id: string | null;
  evidence_excerpt: string | null;
  evidence_sha256: string | null;
  /** When and by which job the latest excerpt was recorded (Day 24). */
  evidence_seen_at: string | null;
  evidence_scan_job_id: string | null;
  correlated_count: number;
  project_name: string | null;
  comment_count: number;
}

/** Plain-text analyst note (Day 24). Append-only: no edit, no delete. */
export interface FindingComment {
  id: string;
  finding_id: string;
  author_id: string | null;
  author_email: string | null;
  author_name: string | null;
  body: string;
  created_at: string;
  /** Create response only: secrets in the text were replaced by [REDACTED]. */
  redacted: boolean;
}

export interface FindingOccurrence {
  id: string;
  scan_job_id: string;
  seen_at: string;
  scanner_version: string | null;
  severity: ApiSeverity;
  raw_reference: string | null;
  evidence_excerpt: string | null;
  evidence_sha256: string | null;
  metadata: Record<string, string | number | boolean>;
}

export interface FindingStatusChange {
  id: string;
  from_status: ApiFindingStatus | null;
  to_status: ApiFindingStatus;
  changed_by_id: string | null;
  changed_by_email: string | null;
  reason: string | null;
  changed_at: string;
}

export type { Page } from "./api";

export interface FindingSummaryCounts {
  project_id: string | null;
  total: number;
  by_status: Record<ApiFindingStatus, number>;
  by_severity: Record<ApiSeverity, number>;
  active_by_severity: Record<ApiSeverity, number>;
  assets_affected: number;
  scanners: Record<string, number>;
  last_seen_at: string | null;
}

export type SortField = "last_seen_at" | "first_seen_at" | "severity" | "status" | "title" | "occurrence_count";

export interface FindingListParams {
  project_id?: string;
  asset_id?: string;
  severity?: ApiSeverity[];
  status?: ApiFindingStatus[];
  scanner?: string;
  module?: FindingModule;
  /** `CWE-<digits>`; anything else is refused with 422. */
  cwe_id?: string;
  search?: string;
  sort?: SortField;
  order?: "asc" | "desc";
  limit?: number;
  offset?: number;
}

const BASE = "/api/v1/findings";

export const listFindings = (params: FindingListParams, signal?: AbortSignal) =>
  request<Page<FindingSummaryItem>>(BASE, { query: { ...params }, signal });

export const getFinding = (id: string, signal?: AbortSignal) =>
  request<FindingDetail>(`${BASE}/${encodeURIComponent(id)}`, { signal });

export const listOccurrences = (id: string, limit = 20, offset = 0, signal?: AbortSignal) =>
  request<Page<FindingOccurrence>>(`${BASE}/${encodeURIComponent(id)}/occurrences`, { query: { limit, offset }, signal });

export const getHistory = (id: string, signal?: AbortSignal) =>
  request<FindingStatusChange[]>(`${BASE}/${encodeURIComponent(id)}/history`, { signal });

export const getSummary = (projectId?: string, signal?: AbortSignal) =>
  request<FindingSummaryCounts>(`${BASE}/summary`, { query: { project_id: projectId }, signal });

export interface StatusUpdate {
  status: ApiFindingStatus;
  reason?: string;
  risk_accepted_until?: string;
  /** The status the analyst was looking at; the server answers 409 if it has changed since. */
  expected_status?: ApiFindingStatus;
}

export const updateStatus = (id: string, body: StatusUpdate) =>
  request<FindingDetail>(`${BASE}/${encodeURIComponent(id)}/status`, { method: "PATCH", body });

/** POST /findings/bulk-status (2026-11-23): one status for 1..200 findings, per-item results. */
export const MAX_BULK_FINDINGS = 200;

export interface BulkStatusUpdate {
  finding_ids: string[];
  status: ApiFindingStatus;
  reason?: string;
  /** accepted_risk only: ISO end of the acceptance (2026-11-26). */
  risk_accepted_until?: string;
}

export interface BulkStatusItem {
  id: string;
  ok: boolean;
  /** False when the finding already had the requested status. */
  changed?: boolean;
  error?: string | null;
}

export interface BulkStatusResult {
  changed: number;
  failed: number;
  results: BulkStatusItem[];
}

export const bulkUpdateStatus = (body: BulkStatusUpdate) =>
  request<BulkStatusResult>(`${BASE}/bulk-status`, { method: "POST", body });

export const listComments = (id: string, limit = 50, offset = 0, signal?: AbortSignal) =>
  request<Page<FindingComment>>(`${BASE}/${encodeURIComponent(id)}/comments`, { query: { limit, offset }, signal });

export const addComment = (id: string, body: string) =>
  request<FindingComment>(`${BASE}/${encodeURIComponent(id)}/comments`, { method: "POST", body: { body } });

/** Transitions the backend allows (mirrors finding_lifecycle.ALLOWED_TRANSITIONS). */
export const ALLOWED_TRANSITIONS: Record<ApiFindingStatus, ApiFindingStatus[]> = {
  open: ["confirmed", "in_progress", "resolved", "accepted_risk", "false_positive"],
  confirmed: ["in_progress", "resolved", "accepted_risk", "false_positive"],
  in_progress: ["confirmed", "resolved", "accepted_risk", "false_positive"],
  resolved: ["open"],
  accepted_risk: ["open"],
  false_positive: ["open"],
};

export const REASON_REQUIRED: ApiFindingStatus[] = ["resolved", "accepted_risk", "false_positive"];
