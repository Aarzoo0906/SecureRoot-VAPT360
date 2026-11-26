/**
 * Platform Overview (Super Admin dashboard, 2026-11-26): platform
 * administration only, from GET /platform/overview. Organisation and user
 * totals, pending invitations, worker health, 14 days of administrative
 * activity, users per organisation, the newest organisations and the latest
 * administrative events. Projects, scan jobs and open findings appear only as
 * platform-wide counts in a secondary row; no tenant's findings, assets or
 * reports are visible here (the API does not return them).
 */
import { Activity, Building2, ChevronRight, ClipboardList, RefreshCw } from "lucide-react";
import { PageHeader, Pill } from "../components/admin/AdminUi";
import { LazyPlatformActivityChart, LazyUsersPerOrganizationChart, PlatformChartSkeleton } from "../components/platform/LazyPlatformCharts";
import { PlatformKpiTile } from "../components/platform/PlatformKpiTile";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { Skeleton, SkeletonRows } from "../components/ui/Skeleton";
import { EmptyState, ErrorState } from "../components/ui/States";
import { useResource } from "../hooks/useResource";
import { getPlatformOverview } from "../services/platform";
import type { PageKey } from "../types";
import { formatDateTime } from "../utils/findings";
import {
  activityRows, activitySeries, normaliseOverview, overviewKpis, usageCounts, usersSeries, type OverviewView,
} from "../utils/platformOverview";
import { organizationStatusLabel } from "../utils/platformOrganizations";

interface Props {
  onNavigate: (page: PageKey) => void;
  /** Opens the organisation's detail on the Organisations page. */
  onOpenOrganization?: (id: string) => void;
}

export function PlatformOverviewPage({ onNavigate, onOpenOrganization }: Props) {
  const overview = useResource("platform-overview", (signal) => getPlatformOverview(signal), { keepPreviousOnReload: true });
  const view = overview.data ? normaliseOverview(overview.data) : null;

  return (
    <div className="space-y-4">
      <PageHeader title="Platform Overview"
                  description="Platform administration: organisations, accounts, invitations and worker health. Tenant data itself is not visible to the platform operator."
                  action={
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" variant="ghost" onClick={() => onNavigate("system-health")}
                              icon={<Activity className="h-3.5 w-3.5" aria-hidden="true" />}>System Health</Button>
                      <Button size="sm" variant="ghost" onClick={overview.reload} disabled={overview.refreshing}
                              icon={<RefreshCw className={`h-3.5 w-3.5 ${overview.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
                    </div>
                  } />
      {overview.state.kind === "error" && !view && (
        <Card><ErrorState title="Platform figures could not be loaded" message={overview.state.message} onRetry={overview.reload} /></Card>
      )}
      {overview.state.kind === "loading" && !view && <OverviewSkeleton />}
      {view && <OverviewContent view={view} onNavigate={onNavigate} onOpenOrganization={onOpenOrganization} />}
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="space-y-4" aria-busy="true">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        {Array.from({ length: 7 }, (_, i) => (
          <Card key={i} className="space-y-2 p-4"><Skeleton className="h-3 w-2/3" /><Skeleton className="h-6 w-1/3" /></Card>
        ))}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card><CardHeader title="Platform activity (last 14 days)" /><div className="h-64"><PlatformChartSkeleton label="platform activity" /></div></Card>
        <Card><CardHeader title="Users per organisation" /><div className="h-64"><PlatformChartSkeleton label="users per organisation" /></div></Card>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card><CardHeader title="Recently created organisations" /><SkeletonRows rows={4} label="Loading organisations" /></Card>
        <Card><CardHeader title="Recent administrative activity" /><SkeletonRows rows={4} label="Loading activity" /></Card>
      </div>
    </div>
  );
}

function OverviewContent({ view, onNavigate, onOpenOrganization }: { view: OverviewView } & Props) {
  const now = new Date();
  const activity = activitySeries(view.dailyActivity);
  const users = usersSeries(view.usersByOrganization);
  const events = activityRows(view.recentActivity, now);
  const openOrg = (id: string) => (onOpenOrganization ? onOpenOrganization(id) : onNavigate("platform-organizations"));

  return (
    <>
      <section aria-label="Platform administration figures" className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        {overviewKpis(view).map((k) => <PlatformKpiTile key={k.key} kpi={k} />)}
      </section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="Platform activity (last 14 days)" description="Administrative platform events and organisations created per day (UTC)." />
          <div className="h-64 px-2 pb-3">
            <LazyPlatformActivityChart data={activity} />
          </div>
        </Card>
        <Card>
          <CardHeader title="Users per organisation"
                      description="All users and active users for the organisations with the most accounts (top 8)." />
          <div className="h-64 px-2 pb-3">
            <LazyUsersPerOrganizationChart data={users} />
          </div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="Recently created organisations"
                      action={<Button size="sm" variant="ghost" onClick={() => onNavigate("platform-organizations")}>Manage organisations</Button>} />
          {view.recentOrganizations.length === 0 ? (
            <EmptyState compact icon={<Building2 className="h-5 w-5" aria-hidden="true" />}>No organisations yet.</EmptyState>
          ) : (
            <ul className="divide-y divide-border">
              {view.recentOrganizations.map((o) => (
                <li key={o.id}>
                  <button type="button" onClick={() => openOrg(o.id)} aria-label={`Open ${o.name}`}
                          className="flex w-full items-center gap-3 px-5 py-3 text-left text-xs hover:bg-surface-raised/50 focus-visible:bg-surface-raised/50 focus-visible:outline-none">
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium text-text-main">{o.name}</span>
                      <span className="block truncate font-mono text-[11px] text-text-dim">{o.slug}</span>
                    </span>
                    <Pill tone={o.status === "active" ? "success" : "warning"}>{organizationStatusLabel(o.status)}</Pill>
                    <span className="hidden w-16 text-right tabular-nums text-text-muted sm:block">{o.users} {o.users === 1 ? "user" : "users"}</span>
                    <time dateTime={o.created_at} className="hidden w-32 text-right text-text-dim md:block">{formatDateTime(o.created_at)}</time>
                    <ChevronRight className="h-4 w-4 shrink-0 text-text-dim" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card>
          <CardHeader title="Recent administrative activity"
                      action={<Button size="sm" variant="ghost" onClick={() => onNavigate("platform-audit")}
                                      icon={<ClipboardList className="h-3.5 w-3.5" aria-hidden="true" />}>Platform Audit</Button>} />
          {events.length === 0 ? (
            <EmptyState compact>No administrative activity recorded yet.</EmptyState>
          ) : (
            <ul className="divide-y divide-border">
              {events.map((e) => (
                <li key={e.key} className="flex items-start gap-3 px-5 py-3 text-xs">
                  <span className="min-w-0 flex-1">
                    <span className="block text-text-main">{e.detail}</span>
                    <span className="block text-[11px] text-text-dim">{e.title} · {e.actor}</span>
                  </span>
                  <time dateTime={e.occurredAt} title={formatDateTime(e.occurredAt)} className="shrink-0 text-[11px] text-text-dim">{e.when}</time>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card>
        <CardHeader title="Usage across organisations (counts only)"
                    description="Platform-wide totals. Individual projects, scans and findings stay private to each organisation." />
        <dl className="grid grid-cols-3 gap-3 px-5 py-3">
          {usageCounts(view).map((k) => (
            <div key={k.key}>
              <dt className="text-[11px] uppercase tracking-wide text-text-dim">{k.label}</dt>
              <dd className="text-lg font-semibold tabular-nums text-text-muted">{k.value ?? "—"}</dd>
            </div>
          ))}
        </dl>
      </Card>
    </>
  );
}
