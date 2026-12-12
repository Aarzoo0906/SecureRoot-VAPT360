/**
 * Security analytics dashboard. Every figure comes from /api/v1/dashboard/*
 * (organisation- and membership-scoped server-side) with the same filters:
 * the selected project (top-bar selector; none = all projects), a date
 * range, an assessment category and a severity. Each widget loads, fails
 * and retries on its own; nothing is invented when data is missing.
 * Two views (2026-12-12): "Simplified" (default: headline figures, vulnerability and closure trends, severity,
 * workstream, oldest open findings) and "Detailed" (every widget). The choice is remembered in this browser.
 */
import { useMemo, useState } from "react";
import { AssetHeatmap } from "../components/dashboard/AssetHeatmap";
import { DashboardFilterBar } from "../components/dashboard/DashboardFilterBar";
import { KpiCards, KpiSkeleton } from "../components/dashboard/KpiCards";
import { ProjectOverview } from "../components/dashboard/ProjectOverview";
import { RecentActivity } from "../components/dashboard/RecentActivity";
import { RiskDistribution } from "../components/dashboard/RiskDistribution";
import { SimpleDashboard } from "../components/dashboard/SimpleDashboard";
import { ScanActivityWidget } from "../components/dashboard/ScanActivityWidget";
import { ScannerHealthList } from "../components/dashboard/ScannerHealthList";
import { TopVulnerabilities } from "../components/dashboard/TopVulnerabilities";
import { TrendWidget } from "../components/dashboard/TrendWidget";
import { AiSummaryPanel } from "../components/ai/AiPanels";
import { Widget } from "../components/dashboard/Widget";
import { SkeletonRows } from "../components/ui/Skeleton";
import { EmptyState, ErrorState } from "../components/ui/States";
import { useNavigation } from "../hooks/useNavigation";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { getDashboardSummary, type AssetRisk } from "../services/dashboard";
import type { PageKey } from "../types";
import {
  DEFAULT_FILTERS, buildDashboardQuery, dashboardQueryString, deriveKpis, resolveRange, severityDistribution,
  type DashboardFilterState,
} from "../utils/dashboardData";
import { formatDateTime } from "../utils/findings";
import { findingsHash } from "../utils/findingFilters";

interface DashboardProps {
  onNavigate: (page: PageKey) => void;
}

const fmtDay = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" });

type DashboardView = "simple" | "detailed";
const VIEW_KEY = "autoinspect.dashboard.view";
function readView(): DashboardView {
  try { return window.localStorage.getItem(VIEW_KEY) === "detailed" ? "detailed" : "simple"; } catch { return "simple"; }
}

export function Dashboard({ onNavigate }: DashboardProps) {
  const { navigateTo } = useNavigation();
  const { projectId, project, state: projectState, select, canBrowse } = useProject();
  const [today] = useState(() => new Date());
  const [filters, setFilters] = useState<DashboardFilterState>(DEFAULT_FILTERS);
  const [view, setView] = useState<DashboardView>(readView);
  const chooseView = (next: DashboardView) => {
    setView(next);
    try { window.localStorage.setItem(VIEW_KEY, next); } catch { /* storage unavailable: the choice lasts for this visit */ }
  };

  const range = useMemo(() => resolveRange(filters, today), [filters, today]);
  const query = useMemo(() => buildDashboardQuery(filters, projectId, today), [filters, projectId, today]);
  const queryKey = dashboardQueryString(query);
  const widget = { query, range, queryKey };

  const summary = useResource(`dash-summary:${queryKey}`, (signal) => getDashboardSummary(query, signal));
  const data = summary.data;
  // Viewers get null operational fields; until the summary arrives we do not know.
  const operational = data ? !(data.assets === null && data.scans_total === null) : null;
  const distribution = data ? severityDistribution(data) : null;

  const openAsset = (asset: AssetRisk) => {
    if (!operational) return onNavigate("vulnerabilities");
    select(asset.project_id);
    navigateTo({ page: "assets", id: asset.asset_id });
  };

  return (
    <div className="mx-auto w-full max-w-[1600px] space-y-5">
      <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
        <div className="min-w-0">
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Security Overview</h2>
          <p className="mt-1 max-w-2xl text-sm text-text-muted">
            Risk, findings and assessment activity across {project ? <span className="text-text-main">{project.name}</span> : "your projects"}.
          </p>
        </div>
        <div className="flex flex-col items-start gap-2 md:items-end">
          <div role="group" aria-label="Dashboard view" className="inline-flex rounded-lg border border-border bg-surface-card p-0.5 text-xs">
            {(["simple", "detailed"] as const).map((option) => (
              <button key={option} type="button" aria-pressed={view === option} onClick={() => chooseView(option)}
                      className={`rounded-md px-3 py-1 font-medium ${view === option ? "bg-primary text-white" : "text-text-muted hover:text-text-main"}`}>
                {option === "simple" ? "Simplified" : "Detailed"}
              </button>
            ))}
          </div>
          <p className="text-xs text-text-dim" aria-live="polite">
            {fmtDay(range.date_from)} – {fmtDay(range.date_to)}
            {data && <> · updated {formatDateTime(data.generated_at)}</>}
          </p>
        </div>
      </div>

      <DashboardFilterBar value={filters} onChange={setFilters} today={today}
                          projectName={project?.name ?? null} projectLoading={projectState === "loading"}
                          onClearProject={projectId && canBrowse ? () => select(null) : null} />

      {view === "simple" && (
        <SimpleDashboard {...widget} summary={summary.state} onReloadSummary={summary.reload} projectId={projectId} today={today}
                         onOpenFindings={() => onNavigate("vulnerabilities")} />
      )}

      {view === "detailed" && <>
      {/* KPI cards */}
      <section aria-label="Key figures">
        {summary.state.kind === "loading" && <KpiSkeleton />}
        {summary.state.kind === "error" && (
          <div className="rounded-card border border-border bg-surface-card">
            <ErrorState compact title="Key figures could not be loaded" message={summary.state.message} onRetry={summary.reload} />
          </div>
        )}
        {data && <KpiCards kpis={deriveKpis(data)} onOpen={onNavigate} />}
      </section>

      {/* AI executive summary: rendered only while the ai-assistant module is enabled */}
      <AiSummaryPanel key={projectId ?? "all"} feature="executive_summary" projectId={projectId} projectName={project?.name ?? null} />

      {/* Risk distribution + trend */}
      <div className="grid min-w-0 grid-cols-1 gap-5 xl:grid-cols-3">
        <Widget title="Risk Distribution" description="Active findings by severity">
          {summary.state.kind === "loading" && <SkeletonRows rows={5} label="Loading risk distribution" />}
          {summary.state.kind === "error" && <ErrorState compact message={summary.state.message} onRetry={summary.reload} />}
          {data && (distribution === null
            ? <EmptyState compact title="Breakdown not available">The server did not return a severity breakdown.</EmptyState>
            : distribution.every((s) => s.count === 0)
              ? <EmptyState compact title="No active findings">Nothing open, confirmed or in progress matches the filters.</EmptyState>
              : <RiskDistribution slices={distribution} onOpen={(severity) => { window.location.hash = findingsHash({ severity }); }} />)}
        </Widget>
        <div className="min-w-0 xl:col-span-2"><TrendWidget {...widget} /></div>
      </div>

      {/* Heatmap + top vulnerabilities */}
      <div className="grid min-w-0 grid-cols-1 gap-5 xl:grid-cols-2">
        <AssetHeatmap {...widget} onOpenAsset={openAsset} />
        <TopVulnerabilities {...widget} onOpen={() => onNavigate("vulnerabilities")} />
      </div>

      {/* Scan activity */}
      <ScanActivityWidget {...widget} operational={operational} onOpenHistory={() => onNavigate("scan-history")} />

      {/* Projects */}
      <ProjectOverview {...widget} operational={operational !== false}
                       onOpenProject={(id) => navigateTo({ page: "projects", id })} />

      {/* Scanner health + activity */}
      <div className="grid min-w-0 grid-cols-1 gap-5 lg:grid-cols-2">
        <ScannerHealthList {...widget} />
        <RecentActivity {...widget} />
      </div>
      </>}
    </div>
  );
}
