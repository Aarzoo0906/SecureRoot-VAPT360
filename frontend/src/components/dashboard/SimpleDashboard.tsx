/**
 * Simplified dashboard (2026-12-12): the few figures a lead checks first. Headline numbers, the open-vulnerability
 * trend, the closure trend, open findings by severity, the workstream by status, and the oldest open findings.
 * Everything comes from existing endpoints (dashboard summary and finding-trends, findings summary and list);
 * nothing is estimated, and a figure the server did not return is shown as "not available".
 */
import { ArrowDownRight, ArrowRight, ArrowUpRight, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { useResource, type LoadState } from "../../hooks/useResource";
import { getFindingTrends, type DashboardSummary } from "../../services/dashboard";
import { getSummary, listFindings, type ApiFindingStatus, type ApiSeverity } from "../../services/findings";
import {
  ageInDays, closureStats, isTrendEmpty, severityDistribution, shapeClosure, shapeTrend, trendDays,
} from "../../utils/dashboardData";
import { findingsHash } from "../../utils/findingFilters";
import { severityName, severityTone } from "../../utils/severity";
import { SkeletonChart, SkeletonRows } from "../ui/Skeleton";
import { EmptyState, ErrorState } from "../ui/States";
import { LazyClosureChart, LazyOpenTrendChart } from "./LazyCharts";
import { RiskDistribution } from "./RiskDistribution";
import { TopVulnerabilities } from "./TopVulnerabilities";
import { Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

const n = (value: number) => value.toLocaleString("en-US");

function Tile({ label, value, note, tone = "text-text-main", icon: Icon, href }: {
  label: string; value: string; note: ReactNode; tone?: string; icon?: LucideIcon; href?: string;
}) {
  const body = (
    <>
      <p className="text-[11px] font-medium uppercase tracking-wide text-text-muted">{label}</p>
      <p className={`mt-1.5 flex items-center gap-1 text-3xl font-semibold tabular-nums ${tone}`}>
        {value}{Icon && <Icon className="h-5 w-5" aria-hidden="true" />}
      </p>
      <p className="mt-1 text-xs text-text-muted">{note}</p>
    </>
  );
  const frame = "dash-enter block min-w-0 rounded-card border border-border bg-surface-card p-4 shadow-card";
  return href
    ? <a href={href} className={`${frame} hover:border-border-strong hover:bg-surface-raised/40`}>{body}</a>
    : <div className={frame}>{body}</div>;
}

const WORK: { status: ApiFindingStatus; label: string; hint: string; bar: string }[] = [
  { status: "open", label: "New", hint: "reported, not triaged", bar: "bg-primary" },
  { status: "confirmed", label: "Confirmed", hint: "awaiting a fix", bar: "bg-high" },
  { status: "in_progress", label: "In progress", hint: "being fixed", bar: "bg-secondary" },
  { status: "accepted_risk", label: "Risk accepted", hint: "open by decision", bar: "bg-info" },
  { status: "resolved", label: "Resolved", hint: "closed", bar: "bg-success" },
];

function Workstream({ projectId }: { projectId: string | null }) {
  const counts = useResource(`dash-work:${projectId ?? "all"}`, (signal) => getSummary(projectId ?? undefined, signal));
  return (
    <Widget title="Workstream" description="Findings by where they are in the process (all dates)">
      <WidgetBody state={counts.state} onRetry={counts.reload} loadingLabel="Loading workstream"
                  isEmpty={(c) => c.total === 0} emptyTitle="No findings recorded"
                  emptyText="Nothing has been ingested for this scope. This is not evidence that it is secure.">
        {(c) => {
          const max = Math.max(1, ...WORK.map((w) => c.by_status[w.status] ?? 0));
          return (
            <ul className="space-y-1 px-3 py-3">
              {WORK.map((w) => {
                const count = c.by_status[w.status] ?? 0;
                return (
                  <li key={w.status}>
                    <a href={findingsHash({ status: w.status })} className="block rounded-md px-2 py-1.5 hover:bg-surface-raised">
                      <span className="flex items-baseline justify-between gap-3 text-xs">
                        <span className="font-medium text-text-main">{w.label} <span className="font-normal text-text-dim">· {w.hint}</span></span>
                        <span className="font-semibold tabular-nums text-text-main">{n(count)}</span>
                      </span>
                      <span className="mt-1 block h-1.5 rounded-full bg-surface-raised" aria-hidden="true">
                        <span className={`block h-1.5 rounded-full ${w.bar}`} style={{ width: `${(count / max) * 100}%` }} />
                      </span>
                    </a>
                  </li>
                );
              })}
            </ul>
          );
        }}
      </WidgetBody>
    </Widget>
  );
}

function OldestOpen({ projectId, severity, today }: { projectId: string | null; severity?: ApiSeverity; today: Date }) {
  const oldest = useResource(`dash-oldest:${projectId ?? "all"}:${severity ?? ""}`, (signal) => listFindings({
    project_id: projectId ?? undefined, severity: severity ? [severity] : undefined,
    status: ["open", "confirmed", "in_progress"], sort: "first_seen_at", order: "asc", limit: 6,
  }, signal));
  return (
    <Widget title="Oldest open findings" description="Open the longest since first detection"
            action={<a href={findingsHash({ sort: "first_seen_at", order: "asc" })} className="inline-flex items-center gap-1 text-xs text-primary-fg hover:underline">All findings<ArrowRight className="h-3 w-3" aria-hidden="true" /></a>}>
      <WidgetBody state={oldest.state} onRetry={oldest.reload} loadingLabel="Loading oldest findings"
                  isEmpty={(page) => page.items.length === 0} emptyTitle="Nothing open" emptyText="No new, confirmed or in-progress findings match the filters.">
        {(page) => (
          <ul className="divide-y divide-border">
            {page.items.map((f) => {
              const age = ageInDays(f.first_seen_at, today);
              return (
                <li key={f.id} className="flex items-center gap-3 px-5 py-2.5">
                  <span className={`shrink-0 rounded-md px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset ${severityTone[f.severity].badge}`}>{severityName[f.severity]}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-xs font-medium text-text-main">{f.title}</span>
                    <span className="block truncate text-[11px] text-text-muted">{f.asset.name}</span>
                  </span>
                  <span className="shrink-0 text-xs tabular-nums text-text-main">{age === null ? "age not available" : `${n(age)} day${age === 1 ? "" : "s"}`}</span>
                </li>
              );
            })}
          </ul>
        )}
      </WidgetBody>
    </Widget>
  );
}

function Headline({ summary, trends }: { summary: DashboardSummary | undefined; trends: LoadState<ReturnType<typeof closureStats>> }) {
  const stats = trends.kind === "ready" ? trends.data : null;
  const pending = trends.kind === "loading" ? "loading…" : "not available";
  const criticalHigh = summary ? summary.findings_active_critical + summary.findings_active_high : null;
  const net = stats?.net ?? 0;
  return (
    <section aria-label="Headline figures" className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      <Tile label="Open vulnerabilities" value={summary ? n(summary.findings_active) : "—"} href={findingsHash({})}
            note="new, confirmed or in progress" />
      <Tile label="Critical and high open" value={criticalHigh === null ? "—" : n(criticalHigh)}
            tone={criticalHigh ? "text-critical-fg" : "text-text-main"} href={findingsHash({ severity: "critical" })}
            note={summary ? `${n(summary.findings_active_critical)} critical · ${n(summary.findings_active_high)} high` : "not available"} />
      <Tile label="Opened in period" value={stats ? n(stats.opened) : "—"} note={stats ? "new plus reopened" : pending} />
      <Tile label="Closed in period" value={stats ? n(stats.closed) : "—"} tone="text-success-fg" note={stats ? "set to resolved" : pending} />
      <Tile label="Closure rate" value={stats ? (stats.rate === null ? "—" : `${stats.rate}%`) : "—"}
            note={stats ? (stats.rate === null ? "nothing was opened in the period" : "closed ÷ opened in the period") : pending} />
      <Tile label="Backlog change" value={stats ? `${net > 0 ? "+" : ""}${n(net)}` : "—"}
            icon={stats && net !== 0 ? (net > 0 ? ArrowUpRight : ArrowDownRight) : undefined}
            tone={!stats || net === 0 ? "text-text-main" : net > 0 ? "text-critical-fg" : "text-success-fg"}
            note={stats ? (net > 0 ? "more opened than closed" : net < 0 ? "more closed than opened" : "opened equals closed") : pending} />
    </section>
  );
}

interface SimpleDashboardProps extends WidgetQueryProps {
  summary: LoadState<DashboardSummary>;
  onReloadSummary: () => void;
  projectId: string | null;
  today: Date;
  onOpenFindings: () => void;
}

export function SimpleDashboard({ query, range, queryKey, summary, onReloadSummary, projectId, today, onOpenFindings }: SimpleDashboardProps) {
  const days = trendDays(range);
  const trends = useResource(`dash-trends:${queryKey}:${days}`, (signal) => getFindingTrends(query, days, signal));
  const points = trends.data ? shapeTrend(trends.data, range) : [];
  const stats: LoadState<ReturnType<typeof closureStats>> = trends.state.kind === "ready"
    ? { kind: "ready", data: closureStats(points) } : (trends.state as LoadState<ReturnType<typeof closureStats>>);
  const data = summary.kind === "ready" ? summary.data : undefined;
  const distribution = data ? severityDistribution(data) : null;
  const chart = (title: string, description: string, emptyText: string, render: () => ReactNode) => (
    <Widget title={title} description={description}>
      <WidgetBody state={trends.state} onRetry={trends.reload} skeleton={<SkeletonChart label={`Loading ${title.toLowerCase()}`} className="h-64" />}
                  isEmpty={(rows) => isTrendEmpty(shapeTrend(rows, range))} emptyTitle="No finding activity in this period" emptyText={emptyText}>
        {() => <div className="h-64 px-3 pb-4 pt-3 sm:px-4" role="img" aria-label={`${title}, ${points.length} days`}>{render()}</div>}
      </WidgetBody>
    </Widget>
  );
  return (
    <div className="space-y-5">
      {summary.kind === "error" && (
        <div className="rounded-card border border-border bg-surface-card">
          <ErrorState compact title="Headline figures could not be loaded" message={summary.message} onRetry={onReloadSummary} />
        </div>
      )}
      <Headline summary={data} trends={stats} />

      <div className="grid min-w-0 grid-cols-1 gap-5 xl:grid-cols-2">
        {chart("Vulnerability trend", "Open backlog at day end, with new findings per day (UTC)",
          "Nothing was detected or open in the selected range and filters.", () => <LazyOpenTrendChart data={points} />)}
        {chart("Closure trend", "Findings closed per day against findings opened",
          "Nothing was opened or closed in the selected range and filters.", () => <LazyClosureChart data={shapeClosure(points)} />)}
      </div>

      <div className="grid min-w-0 grid-cols-1 gap-5 lg:grid-cols-2 xl:grid-cols-3">
        <Widget title="Open by severity" description="Active findings by severity">
          {summary.kind === "loading" && <SkeletonRows rows={5} label="Loading severity breakdown" />}
          {summary.kind === "error" && <ErrorState compact message={summary.message} onRetry={onReloadSummary} />}
          {data && (distribution === null
            ? <EmptyState compact title="Breakdown not available">The server did not return a severity breakdown.</EmptyState>
            : distribution.every((s) => s.count === 0)
              ? <EmptyState compact title="No active findings">Nothing open, confirmed or in progress matches the filters.</EmptyState>
              : <RiskDistribution slices={distribution} onOpen={(severity) => { window.location.hash = findingsHash({ severity }); }} />)}
        </Widget>
        <Workstream projectId={projectId} />
        <div className="min-w-0 lg:col-span-2 xl:col-span-1"><OldestOpen projectId={projectId} severity={query.severity} today={today} /></div>
      </div>

      <TopVulnerabilities query={query} range={range} queryKey={queryKey} onOpen={onOpenFindings} />
    </div>
  );
}
