/**
 * Pure mapping for the analytics dashboard: filters → query, summary → KPI
 * cards, heatmap intensity, trend shaping, labels. No React, no fetch, so
 * every rule is unit-tested under `node --test`.
 *
 * No fake data: a figure the server did not return (null for viewers, or a
 * field an older backend lacks) is reported as unavailable with a reason,
 * never as 0, and no change is shown that is not a returned field.
 */
import type { ActiveScanModule } from "../services/assets.ts";
import type {
  ActivityEvent, AssetRisk, DashboardQuery, DashboardSummary, ScanDay, ScannerHealth, SeverityCounts, TrendDay,
} from "../services/dashboard.ts";
import type { ApiSeverity } from "../services/findings.ts";
import type { PageKey } from "../types";
import { SEVERITY_ORDER } from "./severity.ts";

// ------------------------------------------------------------------ filters
export type RangePreset = "7" | "30" | "90" | "custom";
export const RANGE_PRESETS: readonly { value: Exclude<RangePreset, "custom">; label: string }[] = [
  { value: "7", label: "7 days" }, { value: "30", label: "30 days" }, { value: "90", label: "90 days" },
];
export const MODULE_OPTIONS: readonly { value: ActiveScanModule; label: string }[] = [
  { value: "web", label: "Web" }, { value: "api", label: "API" }, { value: "mobile", label: "Mobile" }, { value: "network", label: "Network" },
];

export interface DashboardFilterState {
  preset: RangePreset;
  /** Custom range bounds (YYYY-MM-DD), used only when preset is "custom". */
  from: string;
  to: string;
  module: ActiveScanModule | "";
  severity: ApiSeverity | "";
}

export const DEFAULT_FILTERS: DashboardFilterState = { preset: "30", from: "", to: "", module: "", severity: "" };

const DAY_MS = 86_400_000;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

/** UTC calendar day of a Date (the backend buckets by UTC day). */
export const isoDay = (d: Date): string => d.toISOString().slice(0, 10);

const parseDay = (s: string): number | null => {
  if (!ISO_DAY.test(s)) return null;
  const t = Date.parse(`${s}T00:00:00Z`);
  return Number.isNaN(t) || isoDay(new Date(t)) !== s ? null : t;
};

/** Error text for a custom range, or null when it is usable. */
export function customRangeError(from: string, to: string, today: Date): string | null {
  const f = parseDay(from), t = parseDay(to);
  if (f === null || t === null) return "Choose both a start and an end date.";
  if (f > t) return "The start date must be on or before the end date.";
  if (t > parseDay(isoDay(today))!) return "The end date cannot be in the future.";
  return null;
}

export interface ResolvedRange { date_from: string; date_to: string; /** Days from date_from up to today, inclusive. */ days: number }

/**
 * Presets end today. A custom range is only applied when valid; otherwise the
 * 30-day default is used (the filter bar shows the error).
 */
export function resolveRange(state: DashboardFilterState, today: Date): ResolvedRange {
  const end = parseDay(isoDay(today))!;
  if (state.preset === "custom" && customRangeError(state.from, state.to, today) === null) {
    const f = parseDay(state.from)!;
    return { date_from: state.from, date_to: state.to, days: Math.round((end - f) / DAY_MS) + 1 };
  }
  const n = state.preset === "custom" ? 30 : Number(state.preset);
  return { date_from: isoDay(new Date(end - (n - 1) * DAY_MS)), date_to: isoDay(today), days: n };
}

export function buildDashboardQuery(state: DashboardFilterState, projectId: string | null, today: Date): DashboardQuery {
  const r = resolveRange(state, today);
  const query: DashboardQuery = { date_from: r.date_from, date_to: r.date_to };
  if (projectId) query.project_id = projectId;
  if (state.module) query.module = state.module;
  if (state.severity) query.severity = state.severity;
  return query;
}

/** Deterministic query string (fixed key order, empty values dropped): the cache key. */
export function dashboardQueryString(query: DashboardQuery, extra: Record<string, number> = {}): string {
  const all: Record<string, string | number | undefined> = { ...query, ...extra };
  const parts = Object.keys(all).sort()
    .filter((k) => all[k] !== undefined && all[k] !== "")
    .map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(String(all[k]))}`);
  return parts.length ? `?${parts.join("&")}` : "";
}

export const clamp = (n: number, min: number, max: number) => Math.min(max, Math.max(min, n));
/** Server limits: finding-trends days 7..365, scan-activity days 1..180. */
export const trendDays = (r: ResolvedRange) => clamp(r.days, 7, 365);
export const scanDays = (r: ResolvedRange) => clamp(r.days, 1, 180);

export const activeFilterCount = (s: DashboardFilterState): number =>
  (s.module ? 1 : 0) + (s.severity ? 1 : 0) + (s.preset !== DEFAULT_FILTERS.preset ? 1 : 0);

// ------------------------------------------------------------------ security score
export const SCORE_FORMULA = "100 − min(100, 10 × critical + 5 × high + 2 × medium + 0.5 × low)";

export function securityScoreTooltip(): string {
  return `Security score = ${SCORE_FORMULA}, over active (open, confirmed, in progress) findings in the current filters. `
    + "A simple triage indicator, not a certification or a compliance rating.";
}

export type ScoreTone = "good" | "fair" | "poor" | "bad";
export function scoreTone(score: number): ScoreTone {
  if (score >= 90) return "good";
  if (score >= 70) return "fair";
  if (score >= 40) return "poor";
  return "bad";
}

// ------------------------------------------------------------------ KPIs
export const RESTRICTED_NOTE = "Not available for your role";
const NOT_PROVIDED = "Not provided by the server";

export type KpiId = "score" | "assets" | "scans" | "running" | "critical" | "high" | "open" | "resolved";
export type KpiTone = "primary" | "secondary" | "warning" | "critical" | "high" | "success" | "score";

export interface Kpi {
  id: KpiId;
  label: string;
  /** Null when the server did not return the figure. */
  value: number | null;
  /** Shown under the value: context or the reason the value is missing. */
  note: string;
  /** "+N this week", only from a real `*_7d` field. */
  weekly: string | null;
  restricted: boolean;
  page: PageKey;
  tone: KpiTone;
  /** Accessible name for the card button. */
  ariaLabel: string;
}

const n = (v: number) => v.toLocaleString("en-US");
const weekly = (v: number | null | undefined, word: string) => (typeof v === "number" ? `+${n(v)} ${word} this week` : null);

export function deriveKpis(s: DashboardSummary): Kpi[] {
  const make = (k: Omit<Kpi, "ariaLabel">): Kpi => ({
    ...k,
    ariaLabel: `${k.label}: ${k.value === null ? k.note : n(k.value)}. Open ${pageName[k.page]}.`,
  });
  const operational = (v: number | null | undefined) => (v === undefined ? { value: null, restricted: false, missing: true }
    : { value: v, restricted: v === null, missing: false });
  const assets = operational(s.assets), scans = operational(s.scans_total), running = operational(s.scans_running);
  const resolved = s.findings_resolved;
  const score = typeof s.security_score === "number" ? s.security_score : null;
  const restrictedOr = (o: { restricted: boolean; missing: boolean }, note: string) =>
    (o.restricted ? RESTRICTED_NOTE : o.missing ? NOT_PROVIDED : note);
  return [
    make({ id: "score", label: "Security Score", value: score, tone: "score", page: "vulnerabilities", restricted: false,
      note: score === null ? NOT_PROVIDED : "Triage indicator · 0–100", weekly: null }),
    make({ id: "assets", label: "Total Assets", value: assets.value, tone: "primary", page: "assets", restricted: assets.restricted,
      note: restrictedOr(assets, `Across ${n(s.projects)} ${s.projects === 1 ? "project" : "projects"}`), weekly: weekly(s.assets_added_7d, "added") }),
    make({ id: "scans", label: "Total Scans", value: scans.value, tone: "secondary", page: "scan-history", restricted: scans.restricted,
      note: restrictedOr(scans, s.scans_by_status ? `${n(s.scans_by_status.completed ?? 0)} completed · ${n(s.scans_by_status.failed ?? 0)} failed` : "Scan jobs in range"),
      weekly: weekly(s.scans_7d, "queued") }),
    make({ id: "running", label: "Running Scans", value: running.value, tone: "secondary", page: "scan-history", restricted: running.restricted,
      note: restrictedOr(running, s.scans_by_status ? `${n(s.scans_by_status.queued ?? 0)} queued` : "Executing now"), weekly: null }),
    make({ id: "critical", label: "Critical Findings", value: s.findings_active_critical, tone: "critical", page: "vulnerabilities", restricted: false,
      note: s.findings_active_critical > 0 ? "Active · fix first" : "No active critical findings", weekly: null }),
    make({ id: "high", label: "High Findings", value: s.findings_active_high, tone: "high", page: "vulnerabilities", restricted: false,
      note: "Active high-severity findings", weekly: null }),
    make({ id: "open", label: "Open Findings", value: s.findings_active, tone: "warning", page: "vulnerabilities", restricted: false,
      note: `${n(s.findings_total)} recorded in total`, weekly: null }),
    make({ id: "resolved", label: "Resolved Findings", value: typeof resolved === "number" ? resolved : null, tone: "success", page: "vulnerabilities",
      restricted: false, note: typeof resolved === "number" ? "Marked resolved" : NOT_PROVIDED, weekly: weekly(s.findings_resolved_7d, "resolved") }),
  ];
}

const pageName: Partial<Record<PageKey, string>> & Record<string, string> = {
  vulnerabilities: "vulnerabilities", assets: "assets", "scan-history": "scan history", projects: "projects",
};

// ------------------------------------------------------------------ severity distribution
export interface SeveritySlice { severity: ApiSeverity; count: number; percent: number }

/** Active findings by severity, or null when the server did not send the breakdown. */
export function severityDistribution(s: DashboardSummary): SeveritySlice[] | null {
  const by = s.findings_active_by_severity;
  if (!by || Object.keys(by).length === 0) return null;
  const total = SEVERITY_ORDER.reduce((sum, k) => sum + (by[k] ?? 0), 0);
  return SEVERITY_ORDER.map((severity) => {
    const count = by[severity] ?? 0;
    return { severity, count, percent: total ? Math.round((count / total) * 1000) / 10 : 0 };
  });
}

// ------------------------------------------------------------------ heatmap
export const HEAT_LEVELS = 5; // 0 = none, 1..4 = increasing

/** 0 for no findings; otherwise 1..4 on a square-root scale of count/max. */
export function heatLevel(count: number, max: number): number {
  if (!(count > 0) || !(max > 0)) return 0;
  return clamp(Math.ceil(Math.sqrt(Math.min(count, max) / max) * 4), 1, 4);
}

/** Fill opacity (0..1) for a heat level. */
export const heatOpacity = (level: number): number => [0, 0.22, 0.42, 0.66, 0.92][clamp(Math.round(level), 0, 4)];

export function heatCellLabel(count: number, severity: ApiSeverity, assetName: string): string {
  const sev = severity === "informational" ? "informational" : severity;
  return `${n(count)} ${sev} ${count === 1 ? "finding" : "findings"} on ${assetName}`;
}

export interface HeatRow { asset: AssetRisk; cells: { severity: ApiSeverity; count: number; level: number }[] }

export function heatmapRows(assets: readonly AssetRisk[]): { rows: HeatRow[]; max: number } {
  const max = assets.reduce((m, a) => Math.max(m, ...SEVERITY_ORDER.map((s) => a.counts[s] ?? 0)), 0);
  return {
    max,
    rows: assets.map((asset) => ({
      asset,
      cells: SEVERITY_ORDER.map((severity) => {
        const count = asset.counts[severity] ?? 0;
        return { severity, count, level: heatLevel(count, max) };
      }),
    })),
  };
}

// ------------------------------------------------------------------ trends / activity
const inRange = (day: string, from: string, to: string) => day >= from && day <= to;

export interface TrendPoint extends TrendDay { label: string }

const shortDay = (day: string) => {
  const t = parseDay(day);
  return t === null ? day : new Date(t).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
};

/** Keeps rows inside [from, to], sorted by day, with a short axis label. */
export function shapeTrend(rows: readonly TrendDay[], range: Pick<ResolvedRange, "date_from" | "date_to">): TrendPoint[] {
  return rows.filter((r) => inRange(r.day, range.date_from, range.date_to))
    .slice().sort((a, b) => a.day.localeCompare(b.day))
    .map((r) => ({ ...r, label: shortDay(r.day) }));
}

export function trendTotals(points: readonly TrendDay[]): { new: number; resolved: number; reopened: number; openEnd: number | null } {
  return points.reduce((t, p) => ({ new: t.new + p.new, resolved: t.resolved + p.resolved, reopened: t.reopened + p.reopened, openEnd: p.open }),
    { new: 0, resolved: 0, reopened: 0, openEnd: null as number | null });
}

export const isTrendEmpty = (points: readonly TrendDay[]): boolean =>
  points.every((p) => p.new === 0 && p.resolved === 0 && p.reopened === 0 && p.open === 0);

export interface ScanPoint extends ScanDay { label: string }
export function shapeScanDays(rows: readonly ScanDay[], range: Pick<ResolvedRange, "date_from" | "date_to">): ScanPoint[] {
  return rows.filter((r) => inRange(r.day, range.date_from, range.date_to))
    .slice().sort((a, b) => a.day.localeCompare(b.day))
    .map((r) => ({ ...r, label: shortDay(r.day) }));
}
export const isScanDaysEmpty = (rows: readonly ScanDay[]) => rows.every((r) => r.completed + r.failed + r.other === 0);

// ------------------------------------------------------------------ formatting
export function formatSeconds(seconds: number | null | undefined): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return "—";
  const s = Math.round(seconds);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60), rs = s % 60;
  if (m < 60) return rs ? `${m}m ${rs}s` : `${m}m`;
  const h = Math.floor(m / 60), rm = m % 60;
  return rm ? `${h}h ${rm}m` : `${h}h`;
}

/** Relative time ("5 min ago") against `now`; "—" for missing/invalid input. */
export function timeAgo(iso: string | null | undefined, now: Date): string {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const s = Math.max(0, Math.round((now.getTime() - t) / 1000));
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.floor(h / 24)} d ago`;
}

/** Honesty label for how a scanner works (shown next to its name). */
export function scannerModeLabel(h: Pick<ScannerHealth, "scanner" | "execution_mode">): string | null {
  if (h.execution_mode === "import") return "Import only";
  if (h.scanner === "openapi-checks") return "Static specification analysis";
  return null;
}

export type HealthTone = "ok" | "warn" | "error" | "idle" | "off";
export function scannerHealthTone(h: Pick<ScannerHealth, "available" | "last_status" | "last_run_at">): HealthTone {
  if (!h.available) return "off";
  if (!h.last_run_at || !h.last_status) return "idle";
  if (h.last_status === "failed" || h.last_status.endsWith("_failed") || h.last_status === "adapter_unavailable") return "error";
  if (["succeeded", "completed"].includes(h.last_status)) return "ok";
  return "warn";
}

const ACTIVITY_LABELS: Record<string, string> = {
  "scan_job.queued": "Scan queued", "scan_job.imported": "Results imported", "execution.completed": "Scan completed",
  "execution.failed": "Scan failed", "finding.status_changed": "Finding status changed", "finding.comment_added": "Comment added",
  "report.generated": "Report generated", "report.downloaded": "Report downloaded", "authorization.approved": "Authorization approved",
  "asset.created": "Asset added", "asset.updated": "Asset updated", "invitation.accepted": "Invitation accepted",
  "project.member_added": "Member added",
};
export const activityLabel = (e: Pick<ActivityEvent, "event_type">): string =>
  ACTIVITY_LABELS[e.event_type] ?? e.event_type.replace(/[._]/g, " ");

export type ActivityTone = "ok" | "error" | "neutral";
export const activityTone = (e: Pick<ActivityEvent, "event_type" | "outcome">): ActivityTone =>
  e.outcome === "failure" || e.outcome === "denied" || e.event_type.endsWith(".failed") ? "error"
    : e.event_type === "execution.completed" || e.event_type === "authorization.approved" ? "ok" : "neutral";

/** Sum of a severity count record (absent keys count as 0). */
export const totalCounts = (c: Partial<SeverityCounts>): number => SEVERITY_ORDER.reduce((s, k) => s + (c[k] ?? 0), 0);

// ------------------------------------------------------------------ count-up
/** Ease-out cubic value at progress p (0..1) from 0 to target; integers stay integers. */
export function countUpValue(target: number, progress: number): number {
  const p = clamp(progress, 0, 1);
  const v = target * (1 - (1 - p) ** 3);
  return Number.isInteger(target) ? Math.round(v) : Math.round(v * 10) / 10;
}

// ------------------------------------------------------------ simplified view (2026-12-12)

export interface ClosureStats {
  /** New plus reopened findings in the period. */
  opened: number;
  closed: number;
  /** closed / opened as a percentage; null when nothing was opened (a rate would be meaningless, not 100%). */
  rate: number | null;
  /** opened minus closed: positive means the backlog grew. */
  net: number;
}

export function closureStats(points: readonly TrendDay[]): ClosureStats {
  const t = trendTotals(points);
  const opened = t.new + t.reopened;
  return { opened, closed: t.resolved, rate: opened > 0 ? Math.round((t.resolved / opened) * 100) : null, net: opened - t.resolved };
}

export interface ClosurePoint { label: string; day: string; opened: number; closed: number }

/** Per-day opened (new + reopened) against closed (resolved). */
export const shapeClosure = (points: readonly TrendPoint[]): ClosurePoint[] =>
  points.map((p) => ({ label: p.label, day: p.day, opened: p.new + p.reopened, closed: p.resolved }));

/** Whole days between an ISO timestamp and `now`; null when the timestamp cannot be read. */
export function ageInDays(iso: string | null | undefined, now: Date): number | null {
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isNaN(t) ? null : Math.max(0, Math.floor((now.getTime() - t) / 86_400_000));
}
