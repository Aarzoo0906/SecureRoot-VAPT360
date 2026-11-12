/**
 * Scan History: project-scoped job list (`GET /projects/{id}/scan-jobs`,
 * server-side status filter, no total) and a detail drawer that polls
 * `GET /scan-jobs/{id}` every 10 s while the job is queued/running and stops
 * at a terminal status. No progress percentages exist on the backend, so
 * none are shown. Cancel is offered only when the server would allow it
 * (queued, and requester or admin) and the server still decides.
 */
import { Ban, History, Play, RefreshCw, Search, X } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { ScanJobForm } from "../components/scans/ScanJobForm";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FilterSelect, FormField, Textarea } from "../components/ui/FormField";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { MAX_ASSET_PAGE, listProjectAssets } from "../services/assets";
import { canChangeFindings } from "../services/auth";
import { MAX_JOB_PAGE, SCAN_JOB_STATUSES, cancelScanJob, getScanJob, listProjectScanJobs, type ScanJob, type ScanJobStatus } from "../services/scanJobs";
import { listScanProfiles } from "../services/scanProfiles";
import { formatDateTime, shortId } from "../utils/findings";
import { canCancel, isTerminal, jobDuration, jobStatusHint, jobStatusLabel, moduleLabel, scanJobErrorMessage } from "../utils/scans";

const POLL_MS = 10_000;

interface Props {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  onOpenProjects: () => void;
  onOpenAsset: (assetId: string) => void;
  onOpenAuthorization: (authorizationId: string) => void;
}

export function ScanJobsPage({ selectedId, onSelect, onOpenProjects, onOpenAsset, onOpenAuthorization }: Props) {
  const { user } = useAuth();
  const toast = useToast();
  const canQueue = canChangeFindings(user);
  const { projectId, project } = useProject();
  const [status, setStatus] = useState<ScanJobStatus | "">("");
  const [query, setQuery] = useState("");
  const [queueing, setQueueing] = useState(false);
  const [version, setVersion] = useState(0);

  const jobs = useResource(`scan-jobs:${projectId ?? ""}:${status}:${version}`, (signal) => listProjectScanJobs(projectId ?? "", { status, limit: MAX_JOB_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });
  const assets = useResource(`assets:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });
  const profiles = useResource("scan-profiles-all", (signal) => listScanProfiles({ include_disabled: true }, signal), { keepPreviousOnReload: true });
  const assetById = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);
  const profileById = useMemo(() => new Map((profiles.data ?? []).map((p) => [p.id, p])), [profiles.data]);
  const loaded = useMemo(() => jobs.data ?? [], [jobs.data]);
  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? loaded.filter((j) => [j.id, j.scanner, assetById.get(j.asset_id)?.target, assetById.get(j.asset_id)?.name, profileById.get(j.profile_id ?? "")?.name, j.error_message].some((v) => v?.toLowerCase().includes(q))) : loaded;
  }, [loaded, query, assetById, profileById]);
  const refresh = () => setVersion((n) => n + 1);

  const columns: Column<ScanJob, "job" | "asset" | "profile" | "status" | "queued" | "duration">[] = [
    { key: "job", header: "Job", className: "font-mono text-[11px]", render: (j) => <span className="text-text-main">{shortId(j.id)}</span> },
    { key: "asset", header: "Asset", className: "max-w-xs", render: (j) => { const a = assetById.get(j.asset_id); return a ? <><p className="truncate text-text-main">{a.name}</p><p className="truncate font-mono text-[11px] text-text-dim">{a.target}</p></> : <span className="font-mono text-[11px] text-text-dim">{shortId(j.asset_id)}</span>; } },
    { key: "profile", header: "Profile", hideBelow: "md", className: "text-text-muted", render: (j) => `${profileById.get(j.profile_id ?? "")?.name ?? j.scanner} · ${moduleLabel[j.module]}` },
    { key: "status", header: "Status", render: (j) => <StatusBadge status={jobStatusLabel[j.status]} /> },
    { key: "queued", header: "Queued", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.queued_at ?? j.created_at) },
    { key: "duration", header: "Run time", hideBelow: "sm", className: "text-text-muted", render: (j) => jobDuration(j) ?? "—" },
  ];

  const header = (
    <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-text-main">Scan History</h2>
        <p className="mt-1 text-sm text-text-muted">{project ? <>Scan jobs of <span className="text-text-main">{project.name}</span>. Status comes from the backend; jobs run only when a worker is available.</> : "Scan jobs of one project. Choose a project in the switcher above."}</p>
      </div>
      {projectId && (
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={refresh} icon={<RefreshCw className={`h-3.5 w-3.5 ${jobs.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canQueue && <Button size="sm" variant="primary" onClick={() => setQueueing(true)} icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}>Queue scan job</Button>}
        </div>
      )}
    </div>
  );

  if (!projectId) {
    return (
      <div className="space-y-4">{header}
        <Card><EmptyState icon={<History className="h-6 w-6" aria-hidden="true" />} title="No project selected" action={<Button size="sm" variant="primary" onClick={onOpenProjects}>Go to Projects</Button>}>Pick a project in the project switcher, or open a project and choose “Open in context”.</EmptyState></Card>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {header}
      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-3">
          <label className="flex min-w-0 flex-1 items-center gap-2 rounded-lg border border-border bg-surface-base px-2.5 py-1.5 text-xs sm:max-w-xs">
            <Search className="h-3.5 w-3.5 shrink-0 text-text-dim" aria-hidden="true" />
            <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} maxLength={100} placeholder="Search job id, asset, profile, error" aria-label="Search loaded scan jobs" className="min-w-0 flex-1 bg-transparent text-text-main placeholder:text-text-dim focus:outline-none" />
            {query && <button type="button" onClick={() => setQuery("")} aria-label="Clear search" className="rounded p-0.5 text-text-dim hover:text-text-main"><X className="h-3.5 w-3.5" aria-hidden="true" /></button>}
          </label>
          <FilterSelect<ScanJobStatus> label="Status (server filter)" value={status} onChange={setStatus} placeholder="All statuses" options={SCAN_JOB_STATUSES.map((s) => ({ value: s, label: jobStatusLabel[s] }))} />
          {jobs.state.kind === "ready" && <p className="text-xs text-text-muted" aria-live="polite">{query ? `${visible.length} of ${loaded.length} loaded match` : `${loaded.length} job${loaded.length === 1 ? "" : "s"}`}</p>}
        </div>
        <ResourceState state={jobs.state} onRetry={refresh} loading={<LoadingState>Loading scan jobs…</LoadingState>} isEmpty={(r) => r.length === 0}
                       empty={<EmptyState icon={<History className="h-6 w-6" aria-hidden="true" />} title={status ? `No ${jobStatusLabel[status].toLowerCase()} jobs` : "No scan jobs yet"}
                                          action={status ? <Button size="sm" variant="ghost" onClick={() => setStatus("")}>Show all</Button> : canQueue && <Button size="sm" variant="primary" onClick={() => setQueueing(true)}>Queue the first scan job</Button>}>
                         {canQueue ? "Jobs are queued against an approved asset with a scan profile." : "Analysts and administrators queue jobs; you will see them here."}
                       </EmptyState>}>
          {() => visible.length === 0 ? <EmptyState compact title="No jobs match" action={<Button size="sm" variant="ghost" onClick={() => setQuery("")}>Clear search</Button>}>Search applies to the {loaded.length} loaded rows.</EmptyState>
                : <Table rows={visible} columns={columns} rowKey={(j) => j.id} caption="Scan jobs" selectedKey={selectedId} onRowClick={(j) => onSelect(j.id)} />}
        </ResourceState>
      </Card>

      {selectedId && (
        <JobDetailDrawer id={selectedId} version={version} assetName={(id) => assetById.get(id)} profileName={(id) => profileById.get(id ?? "")?.name ?? null}
                         projectName={project?.name ?? "project"} onClose={() => onSelect(null)} onOpenAsset={onOpenAsset} onOpenAuthorization={onOpenAuthorization}
                         onChanged={(m) => { toast.success(m); refresh(); }} />
      )}
      {queueing && <ScanJobForm onClose={() => setQueueing(false)} onOpenProjects={onOpenProjects} onQueued={(job) => { setQueueing(false); refresh(); onSelect(job.id); }} />}
    </div>
  );
}

function JobDetailDrawer({ id, version, assetName, profileName, projectName, onClose, onOpenAsset, onOpenAuthorization, onChanged }: {
  id: string; version: number; assetName: (id: string) => { name: string; target: string } | undefined; profileName: (id: string | null) => string | null; projectName: string;
  onClose: () => void; onOpenAsset: (assetId: string) => void; onOpenAuthorization: (authorizationId: string) => void; onChanged: (message: string) => void;
}) {
  const { user } = useAuth();
  const job = useResource(`scan-job:${id}:${version}`, (signal) => getScanJob(id, signal), { keepPreviousOnReload: true });
  const j = job.data;
  const [cancelling, setCancelling] = useState(false);
  const [cancelReason, setCancelReason] = useState("");
  const [cancelBusy, setCancelBusy] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);
  const [now, setNow] = useState(() => new Date());

  // Bounded polling: only while the job is not terminal, one timer, cleared on unmount/terminal.
  const active = j !== null && !isTerminal(j.status);
  const reload = job.reload;
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => { setNow(new Date()); reload(); }, POLL_MS);
    return () => clearInterval(t);
  }, [active, reload]);

  const confirmCancel = async () => {
    if (!j || cancelBusy) return;
    setCancelBusy(true); setCancelError(null);
    try {
      await cancelScanJob(j.id, cancelReason.trim() ? { reason: cancelReason.trim() } : {});
      setCancelling(false); setCancelReason("");
      onChanged("Scan job cancelled.");
    } catch (err) {
      const status = err instanceof ApiError ? err.status : null;
      setCancelError(scanJobErrorMessage(status, err instanceof ApiError ? err.detail : null, "cancel"));
      if (status === 409) reload();
    } finally { setCancelBusy(false); }
  };

  const nextAction = (job: ScanJob): string => {
    switch (job.status) {
      case "queued": return "Nothing to do: a worker will claim it, re-validate the authorization and run the profile. Cancel it if it was queued by mistake.";
      case "running": return "Wait for the worker to finish; this view refreshes every 10 seconds.";
      case "completed": return "Review the findings on the Vulnerabilities page (filter by this asset).";
      case "failed": return "Read the failure reason; fix the cause (authorization, profile, adapter) and queue a new job.";
      case "cancelled": return "Queue a new job if the scan is still needed.";
    }
  };

  return (
    <Drawer open onClose={onClose} size="lg" title={j ? `Scan job ${shortId(j.id)}` : "Scan job"} description={j ? `${projectName} · ${profileName(j.profile_id) ?? j.scanner} · ${moduleLabel[j.module]}` : undefined}
            footer={j && canCancel(j, user) ? <Button size="sm" variant="ghost" onClick={() => setCancelling(true)} icon={<Ban className="h-3.5 w-3.5 text-red-300" aria-hidden="true" />}>Cancel job</Button> : undefined}>
      <ResourceState state={job.state} onRetry={reload} compact>
        {(job) => {
          const a = assetName(job.asset_id);
          return (
            <div className="space-y-4 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge status={jobStatusLabel[job.status]} />
                <span className="text-xs text-text-dim">{jobStatusHint[job.status]}</span>
                {active && <span className="text-[11px] text-text-dim">· auto-refresh on</span>}
              </div>
              {job.error_message && (
                <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-red-300"><span className="font-medium">Failure reason:</span> {job.error_message}</p>
              )}
              <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-[9rem_1fr]">
                {([
                  ["Asset", a ? <button type="button" onClick={() => onOpenAsset(job.asset_id)} className="text-primary hover:underline">{a.name} <span className="font-mono text-text-dim">{a.target}</span></button> : <span className="font-mono">{job.asset_id}</span>],
                  ["Profile", `${profileName(job.profile_id) ?? "—"} · ${job.scanner}`],
                  ["Module", moduleLabel[job.module]],
                  ["Authorization", job.authorization_id ? <button type="button" onClick={() => onOpenAuthorization(job.authorization_id!)} className="font-mono text-primary hover:underline">{shortId(job.authorization_id)}</button> : "—"],
                  ["Approval revision", job.scope_approval_id ? <span className="font-mono">{shortId(job.scope_approval_id)}</span> : "—"],
                  ["Queued", formatDateTime(job.queued_at ?? job.created_at)],
                  ["Started", formatDateTime(job.started_at)],
                  ["Finished", job.cancelled_at ? `${formatDateTime(job.cancelled_at)} (cancelled)` : formatDateTime(job.finished_at)],
                  ["Run time", jobDuration(job, now) ?? "—"],
                  ["Worker", job.worker_id ?? "—"],
                  ["Configuration", <ul className="space-y-0.5">{Object.entries(job.config).map(([k, v]) => <li key={k}><span className="text-text-dim">{k.replace(/_/g, " ")}:</span> {Array.isArray(v) ? v.join(", ") : String(v)}</li>)}</ul>],
                  ["Job id", <span className="font-mono text-text-dim">{job.id}</span>],
                ] as [string, ReactNode][]).map(([k, v]) => <div key={k} className="contents"><dt className="text-text-dim">{k}</dt><dd className="break-words text-text-main">{v}</dd></div>)}
              </dl>
              <p className="rounded-lg border border-border p-3 text-[11px] text-text-dim"><span className="font-medium text-text-muted">What next:</span> {nextAction(job)}</p>
            </div>
          );
        }}
      </ResourceState>

      {j && (
        <ConfirmDialog open={cancelling} title={`Cancel scan job ${shortId(j.id)}?`} tone="danger" confirmLabel="Cancel job" busy={cancelBusy}
                       onConfirm={confirmCancel} onCancel={() => { setCancelling(false); setCancelError(null); }}>
          <p>Only queued jobs can be cancelled; a job already claimed by a worker continues. The cancellation is recorded in the audit log.</p>
          <div className="mt-3">
            <FormField label="Reason (optional)">{(c) => <Textarea {...c} value={cancelReason} onChange={(e) => setCancelReason(e.target.value)} rows={2} maxLength={500} disabled={cancelBusy} />}</FormField>
          </div>
          {cancelError && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-amber-200">{cancelError}</p>}
        </ConfirmDialog>
      )}
    </Drawer>
  );
}
