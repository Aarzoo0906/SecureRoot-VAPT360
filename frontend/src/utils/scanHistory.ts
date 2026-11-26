/**
 * Scan history, rerun and comparison helpers (Day 26). Pure logic for
 * `node --test`; the backend decides every rule shown here again.
 */
import { ApiError } from "../services/api.ts";
import type { ApiSeverity } from "../services/findings.ts";
import type { ComparisonCategory, ComparisonItem, HistoryParams, ScanJob, ScanJobStatus } from "../services/scanJobs.ts";
import type { ScanModule } from "../services/assets.ts";
import { can } from "./permissions.ts";

export const HISTORY_PAGE = 25;

// --------------------------------------------------------------------------
// History filters
// --------------------------------------------------------------------------
export interface HistoryFilters {
  statuses: ScanJobStatus[];
  assetId: string;
  module: ScanModule | "";
  scanner: string;
  mineOnly: boolean;
  from: string;   // YYYY-MM-DD or ""
  to: string;
  order: "desc" | "asc";
}

export const DEFAULT_HISTORY_FILTERS: HistoryFilters = { statuses: [], assetId: "", module: "", scanner: "", mineOnly: false, from: "", to: "", order: "desc" };

const ISO = /^\d{4}-\d{2}-\d{2}$/;

export function historyFilterError(f: HistoryFilters): string | null {
  if ((f.from && !ISO.test(f.from)) || (f.to && !ISO.test(f.to))) return "Use dates in the form YYYY-MM-DD.";
  if (f.from && f.to && f.from > f.to) return "The start date must be on or before the end date.";
  return null;
}

export function historyParams(f: HistoryFilters, userId: string | null, offset: number, limit = HISTORY_PAGE): HistoryParams {
  const p: HistoryParams = { limit, offset, order: f.order };
  if (f.statuses.length) p.status = [...f.statuses];
  if (f.assetId) p.asset_id = f.assetId;
  if (f.module) p.module = f.module;
  if (f.scanner) p.scanner = f.scanner;
  if (f.mineOnly && userId) p.requested_by_id = userId;
  if (f.from) p.queued_from = f.from;
  if (f.to) p.queued_to = f.to;
  return p;
}

export const isFiltered = (f: HistoryFilters) =>
  f.statuses.length > 0 || Boolean(f.assetId || f.module || f.scanner || f.mineOnly || f.from || f.to);

/** "2 findings" for completed jobs; the backend sends null otherwise and we say so. */
export const findingCountText = (job: ScanJob): string =>
  job.finding_count === null || job.finding_count === undefined
    ? (job.status === "completed" ? "not recorded" : "—")
    : `${job.finding_count} finding${job.finding_count === 1 ? "" : "s"}`;

// --------------------------------------------------------------------------
// Rerun
// --------------------------------------------------------------------------
export const RERUNNABLE: readonly ScanJobStatus[] = ["completed", "failed", "cancelled"];

export const canRerun = (job: ScanJob, user: { role: string } | null): boolean =>
  RERUNNABLE.includes(job.status) && can(user?.role, "runScans");

export function rerunErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) return "Your role cannot rerun scans.";
    if (error.status === 404) return "The original scan job no longer exists.";
    if (error.status === 409 && error.detail?.startsWith("Scan not authorized")) {
      return `${error.detail} The rerun was checked against the current authorization and scope, not the old job's.`;
    }
    if ((error.status === 409 || error.status === 422) && error.detail) return error.detail;
    if (error.status === 503) return "The scan queue is unavailable; nothing was queued.";
  }
  return error instanceof Error ? error.message : "The rerun failed.";
}

// --------------------------------------------------------------------------
// Comparison
// --------------------------------------------------------------------------
export interface CategoryMeta { label: string; description: string; symbol: string }

export const CATEGORY_META: Record<ComparisonCategory, CategoryMeta> = {
  new: { label: "New", symbol: "+", description: "Reported by this scan, not by the baseline." },
  reopened: { label: "Reopened", symbol: "↺", description: "Had been closed and was reported again by this scan (reopened automatically)." },
  persisting: { label: "Persisting", symbol: "=", description: "Reported by both scans." },
  severity_increased: { label: "Severity increased", symbol: "▲", description: "Reported by both scans; this scan rated it higher." },
  severity_decreased: { label: "Severity decreased", symbol: "▼", description: "Reported by both scans; this scan rated it lower." },
  unchanged: { label: "Unchanged", symbol: "=", description: "Reported by both scans with the same severity." },
  no_longer_observed: { label: "No longer observed", symbol: "−",
    description: "Reported by the baseline but not by this scan. A resolution candidate only: not verified as fixed." },
};

/** Tab order: what needs attention first. */
export const CATEGORY_TABS: readonly ComparisonCategory[] = ["new", "reopened", "severity_increased", "severity_decreased", "no_longer_observed", "persisting", "unchanged"];

const SEV_LABEL: Record<ApiSeverity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational" };

export function severityChangeText(item: Pick<ComparisonItem, "baseline_severity" | "target_severity">): string {
  const b = item.baseline_severity ? SEV_LABEL[item.baseline_severity] : null;
  const t = item.target_severity ? SEV_LABEL[item.target_severity] : null;
  if (b && t) return b === t ? t : `${b} → ${t}`;
  if (t) return `${t} (not in baseline)`;
  if (b) return `${b} in baseline (not in this scan)`;
  return "Not recorded";
}

/** Earlier completed jobs of the same asset, module and scanner, newest first. */
export function compatibleBaselines(job: ScanJob, candidates: readonly ScanJob[]): ScanJob[] {
  if (job.status !== "completed" || !job.finished_at) return [];
  const end = Date.parse(job.finished_at);
  return candidates
    .filter((c) => c.id !== job.id && c.status === "completed" && c.asset_id === job.asset_id && c.module === job.module
      && c.scanner === job.scanner && c.finished_at !== null && Date.parse(c.finished_at) < end)
    .sort((a, b) => Date.parse(b.finished_at!) - Date.parse(a.finished_at!));
}

export function comparisonUnavailableReason(job: ScanJob, baselines: readonly ScanJob[]): string | null {
  if (job.status !== "completed") return `Only completed scans can be compared; this job is ${job.status}.`;
  if (baselines.length === 0) {
    return "No earlier completed scan of this asset with the same scanner exists, so there is no baseline to compare against.";
  }
  return null;
}

export function comparisonErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 404) return "One of the scans is not part of this project.";
    if ((error.status === 409 || error.status === 422) && error.detail) return error.detail;
    if (error.status === 403) return "Your role cannot compare scans.";
  }
  return error instanceof Error ? error.message : "The comparison could not be loaded.";
}
