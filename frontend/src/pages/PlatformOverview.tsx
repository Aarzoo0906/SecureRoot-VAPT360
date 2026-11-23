/**
 * Platform Overview (Super Admin): aggregate counts from GET /platform/overview.
 * Counts only; no tenant's findings, assets or reports are visible here.
 */
import { RefreshCw } from "lucide-react";
import { KpiTile, PageHeader, Pill } from "../components/admin/AdminUi";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { ErrorState, LoadingState } from "../components/ui/States";
import { useResource } from "../hooks/useResource";
import { getPlatformOverview } from "../services/platform";
import type { PageKey } from "../types";

const workerTone = (s: string) => (s === "operational" ? "success" : s === "stale" ? "warning" : "danger") as "success" | "warning" | "danger";

export function PlatformOverviewPage({ onNavigate }: { onNavigate: (page: PageKey) => void }) {
  const overview = useResource("platform-overview", (signal) => getPlatformOverview(signal), { keepPreviousOnReload: true });
  const o = overview.data;

  return (
    <div className="space-y-4">
      <PageHeader title="Platform Overview" description="Totals across all organisations. Tenant data itself is not visible to the platform operator."
                  action={<Button size="sm" variant="ghost" onClick={overview.reload} disabled={overview.refreshing}
                                  icon={<RefreshCw className={`h-3.5 w-3.5 ${overview.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>} />
      {overview.state.kind === "loading" && <LoadingState>Loading platform figures…</LoadingState>}
      {overview.state.kind === "error" && <ErrorState message={overview.state.message} onRetry={overview.reload} />}
      {o && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <KpiTile label="Organisations" value={o.organizations} hint={`${o.active_organizations} active · ${o.suspended_organizations} suspended`} />
            <KpiTile label="Users" value={o.users} />
            <KpiTile label="Projects" value={o.projects} />
            <KpiTile label="Scan jobs" value={o.scan_jobs} />
            <KpiTile label="Open findings" value={o.open_findings} hint="Count only, across all organisations" />
            <KpiTile label="Healthy workers" value={o.healthy_workers} />
          </div>
          <Card>
            <CardHeader title="Background workers" action={<Button size="sm" onClick={() => onNavigate("system-health")}>System Health</Button>} />
            <div className="flex items-center gap-3 px-5 py-4 text-sm text-text-muted">
              <Pill tone={workerTone(o.worker_status)}>{o.worker_status}</Pill>
              <span>{o.healthy_workers} healthy worker(s) reporting.</span>
            </div>
          </Card>
          <div>
            <Button size="sm" variant="secondary" onClick={() => onNavigate("platform-organizations")}>Manage organisations</Button>
          </div>
        </>
      )}
    </div>
  );
}
