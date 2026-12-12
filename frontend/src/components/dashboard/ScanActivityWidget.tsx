/**
 * Scan activity (GET /dashboard/scan-activity): stacked daily bars, a
 * per-scanner table and the most recent scans. Viewers get 403 from the
 * server, so the request is not sent for them (the summary tells us) and
 * an honest "not available for your role" note is shown instead.
 */
import { useResource } from "../../hooks/useResource";
import type { ScanJobStatus } from "../../services/scanJobs";
import { getScanActivity, type DashboardRecentJob, type ScannerCount } from "../../services/dashboard";
import { formatSeconds, isScanDaysEmpty, scanDays, shapeScanDays } from "../../utils/dashboardData";
import { formatDateTime, scannerLabel } from "../../utils/findings";
import { jobStatusLabel, moduleLabel } from "../../utils/scans";
import { SkeletonChart } from "../ui/Skeleton";
import { StatusBadge } from "../ui/StatusBadge";
import { Table, type Column } from "../ui/Table";
import { Button } from "../ui/Button";
import { LazyScanChart } from "./LazyCharts";
import { RestrictedNote, Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

const scannerName = (id: string) => scannerLabel[id] ?? id;
const moduleName = (m: string) => (moduleLabel as Record<string, string>)[m] ?? m;

const recentColumns: Column<DashboardRecentJob>[] = [
  { key: "scanner", header: "Scanner", className: "whitespace-nowrap text-text-main", render: (j) => scannerName(j.scanner) },
  { key: "module", header: "Category", className: "whitespace-nowrap text-text-muted", render: (j) => moduleName(j.module) },
  { key: "project", header: "Project", className: "whitespace-nowrap text-text-main",
    render: (j) => <span title={j.asset_target}>{j.project_name}</span> },
  { key: "started", header: "Started", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.started_at ?? j.queued_at) },
  { key: "duration", header: "Duration", align: "right", className: "whitespace-nowrap text-text-muted", render: (j) => formatSeconds(j.duration_seconds) },
  { key: "status", header: "Status", className: "whitespace-nowrap",
    render: (j) => <StatusBadge status={jobStatusLabel[j.status as ScanJobStatus] ?? "Queued"} /> },
  { key: "findings", header: "Findings", align: "right", className: "whitespace-nowrap text-text-main",
    render: (j) => (typeof j.findings === "number" ? j.findings.toLocaleString("en-US") : <span className="text-text-dim">—</span>) },
];

const scannerColumns: Column<ScannerCount>[] = [
  { key: "scanner", header: "Scanner", className: "whitespace-nowrap text-text-main", render: (s) => scannerName(s.scanner) },
  { key: "module", header: "Category", className: "whitespace-nowrap text-text-muted", render: (s) => moduleName(s.module) },
  { key: "total", header: "Total", align: "right", render: (s) => s.total.toLocaleString("en-US") },
  { key: "completed", header: "Completed", align: "right", className: "text-success-fg", render: (s) => s.completed.toLocaleString("en-US") },
  { key: "failed", header: "Failed", align: "right", className: "text-critical-fg", render: (s) => s.failed.toLocaleString("en-US") },
];

interface ScanActivityWidgetProps extends WidgetQueryProps {
  /** From the summary: true analyst/admin, false viewer, null not known yet. */
  operational: boolean | null;
  onOpenHistory: () => void;
}

export function ScanActivityWidget({ query, range, queryKey, operational, onOpenHistory }: ScanActivityWidgetProps) {
  const days = scanDays(range);
  const activity = useResource(`dash-scans:${queryKey}:${days}`, (signal) => getScanActivity(query, days, signal),
    { enabled: operational === true });
  const action = operational ? <Button size="sm" variant="ghost" onClick={onOpenHistory}>Scan history</Button> : undefined;

  return (
    <Widget title="Scan Activity" id="scan-heading" action={action}
            description="Scan jobs per day (UTC) by result, per scanner and most recent">
      {operational === false ? <RestrictedNote /> : (
        <WidgetBody state={activity.state} onRetry={activity.reload}
                    skeleton={<SkeletonChart label="Loading scan activity" className="h-72" />}
                    isEmpty={(a) => a.recent.length === 0 && a.by_scanner.length === 0 && isScanDaysEmpty(a.days)}
                    emptyTitle="No scans in this period"
                    emptyText="No scan jobs match the selected range and filters. Queue one from the Scan Center once an asset is in approved scope.">
          {(a) => {
            const points = shapeScanDays(a.days, range);
            const total = points.reduce((s, p) => s + p.completed + p.failed + p.other, 0);
            return (
              <div className="divide-y divide-border">
                <div className="px-3 pb-4 pt-3 sm:px-4">
                  {isScanDaysEmpty(points) ? (
                    <p className="px-2 py-8 text-center text-xs text-text-muted">No scan jobs were created on these days.</p>
                  ) : (
                    <div className="h-60" role="img" aria-label={`Scan activity chart: ${total} scan jobs over ${points.length} days.`}>
                      <LazyScanChart data={points} />
                    </div>
                  )}
                </div>
                <div className="grid min-w-0 grid-cols-1 2xl:grid-cols-5">
                  <section className="min-w-0 2xl:col-span-2 2xl:border-r 2xl:border-border" aria-labelledby="by-scanner-heading">
                    <h3 id="by-scanner-heading" className="px-4 pb-2 pt-3 text-xs font-semibold text-text-main">By scanner</h3>
                    {a.by_scanner.length === 0
                      ? <p className="px-4 pb-4 text-xs text-text-muted">No scanner has run in this period.</p>
                      : <Table rows={a.by_scanner} columns={scannerColumns} rowKey={(s) => `${s.scanner}:${s.module}`} dense caption="Scan jobs per scanner" />}
                  </section>
                  <section className="min-w-0 2xl:col-span-3" aria-labelledby="recent-scans-heading">
                    <h3 id="recent-scans-heading" className="px-4 pb-2 pt-3 text-xs font-semibold text-text-main">Recent scans</h3>
                    {a.recent.length === 0
                      ? <p className="px-4 pb-4 text-xs text-text-muted">No recent scans.</p>
                      : <Table rows={a.recent} columns={recentColumns} rowKey={(j) => j.id} dense caption="Most recent scan jobs"
                               onRowClick={onOpenHistory} />}
                  </section>
                </div>
              </div>
            );
          }}
        </WidgetBody>
      )}
    </Widget>
  );
}
