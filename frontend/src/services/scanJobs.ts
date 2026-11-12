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

export type ScanJobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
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
  created_at: string;
  updated_at: string;
}

export interface ScanJobCreate {
  asset_id: string;
  profile_id: string;
  /** ≤20 keys; validated against the adapter's closed schema server-side. Omitted = profile defaults. */
  config_overrides?: Record<string, string | number | boolean | string[]>;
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
