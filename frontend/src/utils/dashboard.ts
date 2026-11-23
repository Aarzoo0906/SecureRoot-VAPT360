/**
 * Dashboard summary → cards and rows. Pure functions, so the mapping is
 * tested without a browser. Nothing is invented: a figure the caller may
 * not see (viewers: assets, scans) is shown as "—" with a reason, never 0.
 */
import type { DashboardSummary } from "../services/dashboard.ts";
import type { OverviewStat, ScanRecord } from "../types";
import { formatDateTime } from "./findings.ts";
import { jobStatusLabel, moduleLabel } from "./scans.ts";

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const RESTRICTED = "Visible to analysts and administrators";

export function dashboardStats(s: DashboardSummary): OverviewStat[] {
  const week = (n: number | null, word: string): OverviewStat["trend"] =>
    n === null ? undefined : { value: `${n > 0 ? "+" : ""}${n.toLocaleString()} ${word} this week`, direction: n > 0 ? "up" : "flat" };
  return [
    {
      label: "Total Assets",
      value: s.assets ?? "—",
      description: s.assets === null ? RESTRICTED : `Across ${plural(s.projects, "project")}`,
      trend: week(s.assets_added_7d, "new"),
    },
    {
      label: "Total Scans",
      value: s.scans_total ?? "—",
      description: s.scans_by_status === null ? RESTRICTED
        : `${s.scans_by_status.completed.toLocaleString()} completed · ${(s.scans_by_status.queued + s.scans_by_status.running).toLocaleString()} queued or running`,
      trend: week(s.scans_7d, "queued"),
    },
    {
      label: "Open Vulnerabilities",
      value: s.findings_active,
      description: `${s.findings_active_high.toLocaleString()} high · ${plural(s.findings_total, "finding")} recorded`,
      trend: s.findings_resolved_7d > 0 ? { value: `${s.findings_resolved_7d.toLocaleString()} resolved this week`, direction: "down" } : undefined,
    },
    {
      label: "Critical Findings",
      value: s.findings_active_critical,
      description: s.findings_active_critical > 0 ? "Open and require immediate attention" : "No open critical findings",
    },
  ];
}

export function dashboardJobs(s: DashboardSummary): ScanRecord[] | null {
  if (s.recent_jobs === null) return null;
  return s.recent_jobs.map((j) => ({
    id: j.id,
    project: j.project_name,
    asset: j.asset_target,
    assessmentType: moduleLabel[j.module],
    startedAt: formatDateTime(j.started_at ?? j.queued_at),
    status: jobStatusLabel[j.status],
    findings: null,
  }));
}
