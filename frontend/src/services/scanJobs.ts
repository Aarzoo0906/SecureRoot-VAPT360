/**
 * Scan jobs — source of truth: app/api/routes/scan_jobs.py, schemas/scan_job.py,
 * services/scan_job_service.py.
 *
 *   POST /api/v1/projects/{project_id}/scan-jobs     analyst, admin
 *        {asset_id, profile_id, config_overrides?} → 201 ScanJob (status "queued")
 *        404 asset/profile · 422 asset in another project / unsupported asset type / invalid override
 *        409 "Scan not authorized (<reason>): <detail>" · 409 profile disabled · 503 queue unavailable
 *   GET  /api/v1/projects/{project_id}/scan-jobs?status=&limit&offset   analyst, admin → ScanJob[] (no total)
 *   GET  /api/v1/scan-jobs/{id}                      analyst, admin → ScanJob; 404
 *   POST /api/v1/scan-jobs/{id}/cancel               analyst, admin; {reason?}; only the requesting user or an
 *        admin (403), only while "queued" (409) → ScanJob
 *
 * Creation re-validates project/asset consistency, profile eligibility and the
 * authorization decision on the server, and the worker re-validates again
 * before execution. Nothing here can start a scanner: a queued job is only
 * picked up by a separately running worker process.
 */
import { request } from "./api.ts";
import type { ScanModule } from "./assets.ts";
import type { ApiFindingStatus, ApiSeverity } from "./findings.ts";

export type ScanJobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type JobOutcome =
  | "succeeded" | "partial" | "timed_out" | "interrupted" | "cancelled" | "target_unreachable" | "scope_rejected"
  | "execution_failed" | "adapter_unavailable" | "invalid_configuration" | "unsupported_target" | "parsing_failed"
  | "invalid_output" | "unsupported_version" | "lease_expired" | "worker_restarted" | "worker_error" | "ingestion_failed";
export const SCAN_JOB_STATUSES: readonly ScanJobStatus[] = ["queued", "running", "completed", "failed", "cancelled"];

export interface ScanJob {
  id: string;
  project_id: string;
  asset_id: string;
  profile_id: string | null;
  module: ScanModule;
  scanner: string;
  status: ScanJobStatus;
  config: Record<string, unknown>;
  requested_by_id: string | null;
  authorization_id: string | null;
  scope_approval_id: string | null;
  queue_reference: string | null;
  worker_id: string | null;
  queued_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  cancelled_at: string | null;
  cancelled_by_id: string | null;
  error_message: string | null;
  /** Final sprint Day 2: the uploaded APK a mobsf-static job analyses. */
  artifact_id?: string | null;
  /** Final sprint Day 1: what actually happened; null while queued/running or for old jobs. */
  outcome?: JobOutcome | null;
  /** Set when a user asked to stop a running job; the worker honours it at its next lease renewal. */
  cancel_requested_at?: string | null;
  created_at: string;
  updated_at: string;
  /** Day 26: occurrences recorded for the job; null unless it completed. */
  finding_count?: number | null;
  requested_by_name?: string | null;
  profile_key?: string | null;
  profile_name?: string | null;
}

export type ComparisonCategory = "new" | "reopened" | "persisting" | "severity_increased" | "severity_decreased" | "unchanged" | "no_longer_observed";
export type ComparisonItemCategory = Exclude<ComparisonCategory, "persisting">;

export interface ComparisonJobSummary {
  id: string; status: ScanJobStatus; scanner: string; module: ScanModule; profile_id: string | null; profile_name: string | null;
  queued_at: string | null; started_at: string | null; finished_at: string | null; finding_count: number; scanner_version: string | null;
}

export interface ComparisonItem {
  finding_id: string;
  category: ComparisonItemCategory;
  title: string | null;
  location: string | null;
  rule: string | null;
  fingerprint: string;
  baseline_severity: ApiSeverity | null;
  target_severity: ApiSeverity | null;
  current_status: ApiFindingStatus;
  current_severity: ApiSeverity;
  first_seen_at: string;
  last_seen_at: string;
  previously_seen: boolean;
  analyst_verdict: string | null;
}

export interface ScanComparison {
  project_id: string;
  asset_id: string;
  asset_name: string | null;
  asset_target: string | null;
  target_job: ComparisonJobSummary;
  baseline_job: ComparisonJobSummary;
  counts: Record<ComparisonCategory, number>;
  warnings: string[];
  category: ComparisonCategory | null;
  items: ComparisonItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface ScanJobCreate {
  asset_id: string;
  profile_id: string;
  /** ≤20 keys; validated against the adapter's closed schema server-side. Omitted = profile defaults. */
  config_overrides?: Record<string, string | number | boolean | string[]>;
  /** Required for the mobile static profile (an APK uploaded to the same asset); refused for all others. */
  artifact_id?: string;
}

export interface ScanJobCancel { reason?: string }

export interface JobListParams { status?: ScanJobStatus | ""; limit?: number; offset?: number }
export const MAX_JOB_PAGE = 200;

const BASE = "/api/v1/scan-jobs";

export const listProjectScanJobs = (projectId: string, params: JobListParams = {}, signal?: AbortSignal) =>
  request<ScanJob[]>(`/api/v1/projects/${encodeURIComponent(projectId)}/scan-jobs`, { query: { ...params }, signal });

export const getScanJob = (id: string, signal?: AbortSignal) => request<ScanJob>(`${BASE}/${encodeURIComponent(id)}`, { signal });

export const createScanJob = (projectId: string, body: ScanJobCreate) =>
  request<ScanJob>(`/api/v1/projects/${encodeURIComponent(projectId)}/scan-jobs`, { method: "POST", body });

export const cancelScanJob = (id: string, body: ScanJobCancel = {}) =>
  request<ScanJob>(`${BASE}/${encodeURIComponent(id)}/cancel`, { method: "POST", body });

// --------------------------------------------------------------------------
// Day 26: history (server filters + total), rerun, comparison
// --------------------------------------------------------------------------
export interface HistoryParams {
  status?: ScanJobStatus[];
  asset_id?: string;
  module?: ScanModule;
  scanner?: string;
  requested_by_id?: string;
  queued_from?: string;
  queued_to?: string;
  order?: "desc" | "asc";
  limit?: number;
  offset?: number;
}

export interface JobPage { items: ScanJob[]; total: number }

/** Same endpoint as `listProjectScanJobs`; the total comes from X-Total-Count. */
export async function searchProjectScanJobs(projectId: string, params: HistoryParams = {}, signal?: AbortSignal): Promise<JobPage> {
  let total: number | null = null;
  const items = await request<ScanJob[]>(`/api/v1/projects/${encodeURIComponent(projectId)}/scan-jobs`, {
    query: { ...params }, signal, onHeaders: (h) => { const v = Number(h.get("X-Total-Count")); total = Number.isFinite(v) && h.get("X-Total-Count") !== null ? v : null; },
  });
  return { items, total: total ?? items.length };
}

export const rerunScanJob = (id: string) =>
  request<ScanJob>(`${BASE}/${encodeURIComponent(id)}/rerun`, { method: "POST", body: {} });

export interface ComparisonParams { category?: ComparisonCategory; limit?: number; offset?: number }

export const compareScanJobs = (projectId: string, jobId: string, baselineJobId: string, params: ComparisonParams = {}, signal?: AbortSignal) =>
  request<ScanComparison>(`/api/v1/projects/${encodeURIComponent(projectId)}/scan-jobs/${encodeURIComponent(jobId)}/comparison`,
    { query: { baseline_job_id: baselineJobId, ...params }, signal, timeoutMs: 20_000 });
