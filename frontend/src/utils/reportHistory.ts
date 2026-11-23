/**
 * Stored report history (2026-11-23): display and query helpers. Pure, so
 * they run under `node --test`. Every figure comes from the ReportRecord the
 * server returned; nothing is estimated.
 */
import { ApiError } from "../services/api.ts";
import type { OrganizationReportParams, ReportRecord } from "../services/reports.ts";

export type ReportHistoryBadge = "Completed" | "Expired";

/** "expired" from the server, or past `expires_at` locally (the server will answer 410). */
export function isReportExpired(r: Pick<ReportRecord, "status" | "expires_at">, now: Date = new Date()): boolean {
  if (r.status === "expired") return true;
  if (!r.expires_at) return false;
  const t = Date.parse(r.expires_at);
  return !Number.isNaN(t) && t <= now.getTime();
}

export const reportBadge = (r: Pick<ReportRecord, "status" | "expires_at">, now: Date = new Date()): ReportHistoryBadge =>
  isReportExpired(r, now) ? "Expired" : "Completed";

/** 1536 → "1.5 KB". Negative or non-finite sizes show "—" rather than a guess. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

/** Newest first; ties keep a stable order by reference. */
export const sortReportsNewestFirst = (rows: readonly ReportRecord[]): ReportRecord[] =>
  [...rows].sort((a, b) => (b.generated_at.localeCompare(a.generated_at)) || a.reference.localeCompare(b.reference));

/** Human text for a failed download; 410 means the retention policy removed the file. */
export function reportDownloadError(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 410) return "This report has expired under the retention policy and its file is no longer stored. Generate a new report instead.";
    if (error.status === 403) return "Your role cannot download this report.";
    if (error.status === 404) return "This report no longer exists or is not available to you.";
    return error.message;
  }
  return error instanceof Error ? error.message : "The download failed.";
}

export interface ReportDateFilter {
  projectId: string;
  /** "" or YYYY-MM-DD (local calendar days, inclusive). */
  from: string;
  to: string;
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const realDate = (v: string) => ISO_DATE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`))
  && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v;

/** Error text for the date pair, or null when it is usable. */
export function validateReportDateFilter(f: ReportDateFilter): string | null {
  if ((f.from && !realDate(f.from)) || (f.to && !realDate(f.to))) return "Use valid dates (YYYY-MM-DD).";
  if (f.from && f.to && f.from > f.to) return "The start date must be on or before the end date.";
  return null;
}

/**
 * Query for GET /organization/reports: whole UTC days, `to` inclusive up to
 * 23:59:59.999. Empty values are left out (the request helper drops them).
 */
export function organizationReportQuery(f: ReportDateFilter, limit = 100, offset = 0): OrganizationReportParams {
  const params: OrganizationReportParams = { limit, offset };
  if (f.projectId) params.project_id = f.projectId;
  if (f.from && realDate(f.from)) params.generated_from = `${f.from}T00:00:00Z`;
  if (f.to && realDate(f.to)) params.generated_to = `${f.to}T23:59:59.999Z`;
  return params;
}

/** Categories a stored report was limited to, from its parameters; null = all. */
export function reportModulesFromParameters(parameters: Record<string, unknown> | null | undefined): string[] | null {
  const value = parameters?.modules;
  if (!Array.isArray(value) || value.length === 0) return null;
  return value.filter((m): m is string => typeof m === "string");
}
