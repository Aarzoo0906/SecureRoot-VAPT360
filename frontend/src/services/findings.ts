/** Typed client for /api/v1/findings. Shapes mirror backend/app/schemas/finding.py. */
import { request, type Page } from "./api";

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
  correlated_count: number;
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
}

export const updateStatus = (id: string, body: StatusUpdate) =>
  request<FindingDetail>(`${BASE}/${encodeURIComponent(id)}/status`, { method: "PATCH", body });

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
