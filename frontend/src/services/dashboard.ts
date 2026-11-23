/**
 * Dashboard data, computed server-side from real records and limited to the
 * caller's organisation and projects (backend/app/api/routes/dashboard.py).
 * Asset and scan figures are null for viewers, who cannot read assets or
 * scan jobs anywhere else either; scan activity returns 403 for them.
 *
 * Every endpoint accepts the same optional filters (`DashboardQuery`):
 * project_id, date_from / date_to (YYYY-MM-DD), module, severity.
 */
import { request } from "./api.ts";
import type { ActiveScanModule, ScanModule } from "./assets.ts";
import type { ApiSeverity } from "./findings.ts";
import type { ScanJobStatus } from "./scanJobs.ts";

export type SeverityCounts = Record<ApiSeverity, number>;

export interface DashboardQuery {
  project_id?: string;
  date_from?: string;
  date_to?: string;
  module?: ActiveScanModule;
  severity?: ApiSeverity;
}

export interface DashboardRecentJob {
  id: string;
  project_id: string;
  project_name: string;
  asset_target: string;
  module: ScanModule;
  scanner: string;
  status: ScanJobStatus;
  outcome?: string | null;
  queued_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds?: number | null;
  findings?: number;
}

export interface DashboardSummary {
  projects: number;
  assets: number | null;
  assets_added_7d: number | null;
  scans_total: number | null;
  scans_7d: number | null;
  scans_running?: number | null;
  scans_by_status: Record<ScanJobStatus, number> | null;
  findings_total: number;
  findings_active: number;
  findings_active_critical: number;
  findings_active_high: number;
  findings_active_by_severity?: Partial<SeverityCounts>;
  findings_resolved?: number;
  findings_resolved_7d: number;
  security_score?: number;
  recent_jobs: DashboardRecentJob[] | null;
  generated_at: string;
}

export interface AssetRisk {
  asset_id: string;
  asset_name: string;
  asset_target: string;
  asset_type: string;
  project_id: string;
  project_name: string;
  counts: Partial<SeverityCounts>;
  weighted: number;
}

export interface ScanDay { day: string; completed: number; failed: number; other: number }
export interface ScannerCount { scanner: string; module: string; total: number; completed: number; failed: number }
export interface ScanActivity { days: ScanDay[]; by_scanner: ScannerCount[]; recent: DashboardRecentJob[] }

export interface TrendDay { day: string; new: number; resolved: number; reopened: number; open: number }

export interface ProjectRisk {
  project_id: string;
  project_name: string;
  client_name: string;
  assets: number;
  scans: number;
  open_findings: number;
  critical: number;
  high: number;
  last_scan_at: string | null;
  security_score: number;
}

export interface TopVulnerability {
  title: string;
  cwe_id: string | null;
  severity: ApiSeverity;
  findings: number;
  occurrences: number;
  affected_assets: number;
}

export interface ScannerHealth {
  scanner: string;
  display_name: string;
  module: string;
  execution_mode: string;
  available: boolean;
  last_run_at: string | null;
  last_success_at: string | null;
  last_status: string | null;
  last_error: string | null;
  version: string | null;
}

export interface ActivityEvent {
  occurred_at: string;
  event_type: string;
  actor: string | null;
  project_id: string | null;
  project_name: string | null;
  detail: string;
  outcome: string;
}

const BASE = "/api/v1/dashboard";
type Extra = Record<string, number>;
const q = (query: DashboardQuery, extra: Extra = {}) => ({ ...query, ...extra });

export const getDashboardSummary = (query: DashboardQuery = {}, signal?: AbortSignal) =>
  request<DashboardSummary>(`${BASE}/summary`, { query: q(query), signal });

export const getAssetSeverity = (query: DashboardQuery, limit = 12, signal?: AbortSignal) =>
  request<AssetRisk[]>(`${BASE}/asset-severity`, { query: q(query, { limit }), signal });

export const getScanActivity = (query: DashboardQuery, days = 30, signal?: AbortSignal) =>
  request<ScanActivity>(`${BASE}/scan-activity`, { query: q(query, { days }), signal });

export const getFindingTrends = (query: DashboardQuery, days = 90, signal?: AbortSignal) =>
  request<TrendDay[]>(`${BASE}/finding-trends`, { query: q(query, { days }), signal });

export const getProjectRisk = (query: DashboardQuery, signal?: AbortSignal) =>
  request<ProjectRisk[]>(`${BASE}/projects`, { query: q(query), signal });

export const getTopVulnerabilities = (query: DashboardQuery, limit = 10, signal?: AbortSignal) =>
  request<TopVulnerability[]>(`${BASE}/top-vulnerabilities`, { query: q(query, { limit }), signal });

export const getScannerHealth = (query: DashboardQuery, signal?: AbortSignal) =>
  request<ScannerHealth[]>(`${BASE}/scanner-health`, { query: q(query), signal });

export const getRecentActivity = (query: DashboardQuery, limit = 20, signal?: AbortSignal) =>
  request<ActivityEvent[]>(`${BASE}/recent-activity`, { query: q(query, { limit }), signal });
