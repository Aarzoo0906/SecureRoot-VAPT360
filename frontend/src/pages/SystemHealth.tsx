/**
 * System Health (Super Admin): GET /workers/status with the per-worker list
 * the backend fills for platform operators, plus the API health check.
 */
import { RefreshCw } from "lucide-react";
import { DetailRow, KpiTile, PageHeader, Pill, type PillTone } from "../components/admin/AdminUi";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States";
import { Table } from "../components/ui/Table";
import { useResource } from "../hooks/useResource";
import { API_BASE_URL, checkBackendHealth } from "../services/api";
import { getWorkerStatus, type WorkerState } from "../services/workers";
import { formatDateTime } from "../utils/findings";
import { WORKER_MESSAGES } from "../utils/workerStatus";

const STATE_TONE: Record<WorkerState, PillTone> = {
  healthy: "success", starting: "primary", shutting_down: "warning", stopped: "info", stale: "danger",
};
const STATE_LABEL: Record<WorkerState, string> = {
  healthy: "Healthy", starting: "Starting", shutting_down: "Shutting down", stopped: "Stopped", stale: "Stale",
};

export function SystemHealthPage() {
  const status = useResource("system-health-workers", (signal) => getWorkerStatus(signal), { keepPreviousOnReload: true });
  const health = useResource("system-health-api", (signal) => checkBackendHealth(signal), { keepPreviousOnReload: true });
  const w = status.data;
  const reload = () => { status.reload(); health.reload(); };

  return (
    <div className="space-y-4">
      <PageHeader title="System Health" description="API reachability and the background workers that run scans."
                  action={<Button size="sm" variant="ghost" onClick={reload} disabled={status.refreshing}
                                  icon={<RefreshCw className={`h-3.5 w-3.5 ${status.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>} />
      <Card>
        <CardHeader title="API" />
        <dl className="px-5 py-3">
          <DetailRow label="Endpoint"><span className="font-mono">{API_BASE_URL}</span></DetailRow>
          <DetailRow label="Status">
            {health.state.kind === "ready" ? <Pill tone="success">{health.state.data.status}</Pill>
              : health.state.kind === "error" ? <Pill tone="danger">unreachable</Pill> : "checking…"}
          </DetailRow>
        </dl>
      </Card>

      {status.state.kind === "loading" && <LoadingState>Loading worker status…</LoadingState>}
      {status.state.kind === "error" && <ErrorState message={status.state.message} onRetry={status.reload} />}
      {w && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <KpiTile label="Healthy" value={w.healthy_workers} />
            <KpiTile label="Starting" value={w.starting_workers} />
            <KpiTile label="Shutting down" value={w.shutting_down_workers} />
            <KpiTile label="Stale" value={w.stale_workers} hint={`No heartbeat for ${w.stale_after_seconds}s`} />
          </div>
          <Card>
            <CardHeader title="Workers" description={`${WORKER_MESSAGES[w.status] ?? w.message} · checked ${formatDateTime(w.checked_at)}`} />
            {w.workers === null ? (
              <EmptyState compact>The per-worker list is not available to this account.</EmptyState>
            ) : w.workers.length === 0 ? (
              <EmptyState compact>No worker has reported yet. Start one with the worker command.</EmptyState>
            ) : (
              <Table rows={w.workers} rowKey={(r) => r.worker_id} caption="Workers" columns={[
                { key: "id", header: "Worker", render: (r) => <span className="font-mono text-text-main">{r.worker_id}</span> },
                { key: "state", header: "State", render: (r) => <Pill tone={STATE_TONE[r.state] ?? "info"}>{STATE_LABEL[r.state] ?? r.state}</Pill> },
                { key: "heartbeat", header: "Last heartbeat", render: (r) => formatDateTime(r.last_heartbeat_at) },
                { key: "started", header: "Started", hideBelow: "md", render: (r) => formatDateTime(r.started_at) },
                { key: "jobs", header: "Jobs processed", align: "right", hideBelow: "sm", render: (r) => r.jobs_processed },
                { key: "current", header: "Current job", hideBelow: "lg", render: (r) => r.current_job_id ? <span className="font-mono text-[11px]">{r.current_job_id}</span> : "—" },
              ]} />
            )}
          </Card>
        </>
      )}
    </div>
  );
}
