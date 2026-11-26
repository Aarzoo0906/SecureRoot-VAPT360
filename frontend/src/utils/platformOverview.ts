/**
 * Super Admin dashboard and platform audit helpers (2026-11-26). Pure, so
 * they run under `node --test`. Every figure comes from GET /platform/overview
 * or GET /platform/audit-events; nothing is invented. A field the server did
 * not send (an older backend) is shown as "—", never as 0.
 */
import type { AuditEvent } from "../services/auditEvents.ts";
import type {
  PlatformActivityDay, PlatformActivityItem, PlatformOrganizationUsers, PlatformOverview, PlatformRecentOrganization,
} from "../services/platform.ts";

// ---------------------------------------------------------------- overview normalisation

/** The overview with every optional list present and every missing count as null. */
export interface OverviewView {
  organizations: number | null;
  activeOrganizations: number | null;
  suspendedOrganizations: number | null;
  users: number | null;
  activeUsers: number | null;
  pendingInvitations: number | null;
  projects: number | null;
  scanJobs: number | null;
  openFindings: number | null;
  workerStatus: string | null;
  healthyWorkers: number | null;
  recentOrganizations: PlatformRecentOrganization[];
  recentActivity: PlatformActivityItem[];
  dailyActivity: PlatformActivityDay[];
  usersByOrganization: PlatformOrganizationUsers[];
}

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const list = <T>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : []);

export function normaliseOverview(o: Partial<PlatformOverview> | null | undefined): OverviewView {
  const src = o ?? {};
  return {
    organizations: num(src.organizations),
    activeOrganizations: num(src.active_organizations),
    suspendedOrganizations: num(src.suspended_organizations),
    users: num(src.users),
    activeUsers: num(src.active_users),
    pendingInvitations: num(src.pending_invitations),
    projects: num(src.projects),
    scanJobs: num(src.scan_jobs),
    openFindings: num(src.open_findings),
    workerStatus: typeof src.worker_status === "string" && src.worker_status ? src.worker_status : null,
    healthyWorkers: num(src.healthy_workers),
    recentOrganizations: list<PlatformRecentOrganization>(src.recent_organizations),
    recentActivity: list<PlatformActivityItem>(src.recent_activity),
    dailyActivity: list<PlatformActivityDay>(src.daily_activity),
    usersByOrganization: list<PlatformOrganizationUsers>(src.users_by_organization),
  };
}

// ---------------------------------------------------------------- KPI tiles

export type KpiTone = "default" | "success" | "warning" | "danger";

export interface Kpi {
  key: string;
  label: string;
  value: number | string | null;
  hint?: string;
  tone: KpiTone;
}

export type WorkerTone = "success" | "warning" | "danger" | "info";

export interface WorkerHealth {
  tone: WorkerTone;
  label: string;
  hint: string;
}

/** worker_status from the registry: operational | stale | unavailable (anything else is shown as-is). */
export function workerHealth(status: string | null, healthy: number | null): WorkerHealth {
  const count = healthy === null ? "Unknown number of" : String(healthy);
  const plural = healthy === 1 ? "worker" : "workers";
  const reporting = `${count} healthy ${plural} reporting`;
  switch (status) {
    case "operational":
    case "healthy":
      return { tone: "success", label: "Operational", hint: reporting };
    case "stale":
      return { tone: "warning", label: "Stale", hint: `${reporting}; the most recent worker stopped without signing off` };
    case "unavailable":
      return { tone: "danger", label: "Unavailable", hint: `${reporting}; scans will queue until a worker starts` };
    case null:
      return { tone: "info", label: "Unknown", hint: "The server did not report worker status" };
    default:
      return { tone: "info", label: status, hint: reporting };
  }
}

const percent = (part: number | null, whole: number | null): string | null =>
  part === null || whole === null || whole === 0 ? null : `${Math.round((part / whole) * 100)}%`;

/** The primary KPI row: platform administration only (no vulnerability metrics). */
export function overviewKpis(v: OverviewView): Kpi[] {
  const activeShare = percent(v.activeUsers, v.users);
  const worker = workerHealth(v.workerStatus, v.healthyWorkers);
  return [
    { key: "organizations", label: "Organisations", value: v.organizations, tone: "default",
      hint: "All tenants on the platform" },
    { key: "active-organizations", label: "Active organisations", value: v.activeOrganizations, tone: "success",
      hint: "Users can sign in" },
    { key: "suspended-organizations", label: "Suspended organisations", value: v.suspendedOrganizations,
      tone: v.suspendedOrganizations ? "warning" : "default", hint: "Sign-in blocked; data kept" },
    { key: "users", label: "Users", value: v.users, tone: "default", hint: "Tenant accounts (Super Admins excluded)" },
    { key: "active-users", label: "Active users", value: v.activeUsers, tone: "success",
      hint: activeShare ? `${activeShare} of all users` : "Accounts that can sign in" },
    { key: "pending-invitations", label: "Pending invitations", value: v.pendingInvitations,
      tone: v.pendingInvitations ? "warning" : "default", hint: "Open and not yet expired" },
    { key: "workers", label: "Worker health", value: worker.label, hint: worker.hint,
      tone: worker.tone === "info" ? "default" : worker.tone },
  ];
}

/** Secondary row: platform-wide counts only; no tenant detail behind them. */
export function usageCounts(v: OverviewView): Kpi[] {
  return [
    { key: "projects", label: "Projects", value: v.projects, tone: "default" },
    { key: "scan-jobs", label: "Scan jobs", value: v.scanJobs, tone: "default" },
    { key: "open-findings", label: "Open findings", value: v.openFindings, tone: "default" },
  ];
}

// ---------------------------------------------------------------- chart series

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "2026-11-26" → "26 Nov" (UTC, as the server buckets); anything else is returned unchanged. */
export function dayLabel(day: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!m) return day;
  const month = Number(m[2]);
  if (month < 1 || month > 12) return day;
  return `${Number(m[3])} ${MONTHS[month - 1]}`;
}

export interface ActivityPoint {
  day: string;
  label: string;
  events: number;
  organizationsCreated: number;
}

/** daily_activity → chart points, oldest first (sorted defensively). */
export function activitySeries(days: readonly PlatformActivityDay[]): ActivityPoint[] {
  return [...days]
    .filter((d) => d && typeof d.day === "string")
    .sort((a, b) => a.day.localeCompare(b.day))
    .map((d) => ({
      day: d.day,
      label: dayLabel(d.day),
      events: num(d.events) ?? 0,
      organizationsCreated: num(d.organizations_created) ?? 0,
    }));
}

export const hasActivity = (points: readonly ActivityPoint[]): boolean =>
  points.some((p) => p.events > 0 || p.organizationsCreated > 0);

export interface UsersPoint {
  name: string;
  /** Axis label: long names are shortened; the tooltip shows `name`. */
  label: string;
  users: number;
  activeUsers: number;
}

export const MAX_AXIS_LABEL = 14;

export function shortLabel(name: string, max = MAX_AXIS_LABEL): string {
  const n = name.trim();
  return n.length > max ? `${n.slice(0, max - 1)}…` : n;
}

/** users_by_organization → chart points in server order (most users first). */
export function usersSeries(rows: readonly PlatformOrganizationUsers[]): UsersPoint[] {
  return rows.map((r) => ({
    name: r.name,
    label: shortLabel(r.name),
    users: num(r.users) ?? 0,
    activeUsers: num(r.active_users) ?? 0,
  }));
}

export const hasUsers = (points: readonly UsersPoint[]): boolean => points.some((p) => p.users > 0);

// ---------------------------------------------------------------- activity lists

/** "organization.created" → "Organisation created"; "platform.user_status_changed" → "Platform user status changed". */
export function eventTypeLabel(eventType: string): string {
  const words = eventType.replace(/[._:-]+/g, " ").trim().replace(/\borganization/gi, "organisation").replace(/\s+/g, " ");
  if (!words) return eventType;
  return words.charAt(0).toUpperCase() + words.slice(1).toLowerCase();
}

/** Relative time ("5 min ago"); "—" for missing/invalid input. */
export function relativeTime(iso: string | null | undefined, now: Date): string {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const s = Math.max(0, Math.round((now.getTime() - t) / 1000));
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.floor(h / 24);
  return d === 1 ? "yesterday" : `${d} days ago`;
}

export interface ActivityRow {
  key: string;
  title: string;
  detail: string;
  actor: string;
  when: string;
  occurredAt: string;
}

export const UNNAMED_ACTOR = "System or removed account";

export function activityRows(items: readonly PlatformActivityItem[], now: Date): ActivityRow[] {
  return items.map((item, i) => ({
    key: `${item.occurred_at}:${item.event_type}:${i}`,
    title: eventTypeLabel(item.event_type),
    detail: item.detail || "—",
    actor: item.actor_name?.trim() || UNNAMED_ACTOR,
    when: relativeTime(item.occurred_at, now),
    occurredAt: item.occurred_at,
  }));
}

// ---------------------------------------------------------------- platform audit log

export const AUDIT_PAGE_SIZE = 100;

export interface AuditRequest {
  limit: number;
  offset: number;
}

/**
 * The requests that load the first `count` events plus one more (to know
 * whether "Load more" should be offered), split into chunks the backend
 * accepts (limit <= max).
 */
export function auditRequests(count: number, max = 500): AuditRequest[] {
  const wanted = Math.max(1, Math.floor(count)) + 1;
  const out: AuditRequest[] = [];
  for (let offset = 0; offset < wanted; offset += max) out.push({ offset, limit: Math.min(max, wanted - offset) });
  return out;
}

/** Concatenated chunks → the shown rows and whether more exist (duplicates by id dropped). */
export function auditPage<E extends { id: string }>(chunks: readonly (readonly E[])[], count: number): { rows: E[]; hasMore: boolean } {
  const seen = new Set<string>();
  const all: E[] = [];
  for (const chunk of chunks) for (const e of chunk) if (!seen.has(e.id)) { seen.add(e.id); all.push(e); }
  return { rows: all.slice(0, count), hasMore: all.length > count };
}

export interface Option {
  value: string;
  label: string;
}

/** Distinct event types among the loaded events, alphabetical, with a readable label. */
export function eventTypeOptions(events: readonly Pick<AuditEvent, "event_type">[]): Option[] {
  return [...new Set(events.map((e) => e.event_type))].sort().map((t) => ({ value: t, label: `${eventTypeLabel(t)} (${t})` }));
}

export function filterAuditEvents<E extends Pick<AuditEvent, "event_type" | "outcome">>(
  events: readonly E[], filters: { eventType?: string; outcome?: string },
): E[] {
  return events.filter((e) => (!filters.eventType || e.event_type === filters.eventType)
    && (!filters.outcome || e.outcome === filters.outcome));
}

export type OutcomeTone = "success" | "danger" | "info";
export const outcomeTone = (outcome: string): OutcomeTone =>
  outcome === "success" ? "success" : outcome === "failure" || outcome === "denied" || outcome === "error" ? "danger" : "info";

export const actorTypeLabel = (actorType: string): string =>
  ({ user: "User", worker: "Worker", system: "System", anonymous: "Anonymous" } as Record<string, string>)[actorType] ?? actorType;

// ---------------------------------------------------------------- lazy chart errors

/** A failed download of a lazily imported chunk (new deploy, offline, dev server restart), across browsers. */
export function isChunkLoadError(error: unknown): boolean {
  const text = error instanceof Error ? `${error.name} ${error.message}` : String(error ?? "");
  return /Failed to fetch dynamically imported module|Importing a module script failed|error loading dynamically imported module|ChunkLoadError|Loading chunk [\w-]+ failed/i
    .test(text);
}
