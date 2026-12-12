/**
 * Scan job detail drawer, shared by Scan History and the Network Security
 * Assessment page. Polls `GET /scan-jobs/{id}` every 10 s while the job is
 * queued/running and stops at a terminal status. No progress percentages
 * exist on the backend, so none are shown. Cancel is offered only when the
 * server would allow it (queued, and requester or admin) and the server
 * still decides. `extra` renders module-specific content under the facts
 * (e.g. the Nmap results notice) once the job has loaded.
 */
import { Ban, RotateCcw } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useAuth } from "../../hooks/useAuth";
import { useResource } from "../../hooks/useResource";
import { ApiError } from "../../services/api";
import { cancelScanJob, getScanJob, rerunScanJob, type ScanJob } from "../../services/scanJobs";
import { formatDateTime, shortId } from "../../utils/findings";
import { canRerun, findingCountText, rerunErrorMessage } from "../../utils/scanHistory";
import { canCancel, isTerminal, jobDuration, jobStatusHint, jobStatusLabel, moduleLabel, outcomeText, scanJobErrorMessage } from "../../utils/scans";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Drawer } from "../ui/Drawer";
import { FormField, Textarea } from "../ui/FormField";
import { ResourceState } from "../ui/States";
import { StatusBadge } from "../ui/StatusBadge";

export const POLL_MS = 10_000;

export function JobDetailDrawer({ id, version, assetName, profileName, projectName, onClose, onOpenAsset, onOpenAuthorization, onChanged, extra, onRerun }: {
  id: string; version: number; assetName: (id: string) => { name: string; target: string } | undefined; profileName: (id: string | null) => string | null; projectName: string;
  onClose: () => void; onOpenAsset: (assetId: string) => void; onOpenAuthorization: (authorizationId: string) => void; onChanged: (message: string) => void;
  /** Module-specific panel rendered under the job facts once the job is loaded. */
  extra?: (job: ScanJob) => ReactNode;
  /** Day 26: offer "Rerun" for finished jobs; called with the NEW job. */
  onRerun?: (newJob: ScanJob) => void;
}) {
  const { user } = useAuth();
  const [rerunOpen, setRerunOpen] = useState(false);
  const [rerunBusy, setRerunBusy] = useState(false);
  const [rerunError, setRerunError] = useState<string | null>(null);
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
      const updated = await cancelScanJob(j.id, cancelReason.trim() ? { reason: cancelReason.trim() } : {});
      setCancelling(false); setCancelReason("");
      onChanged(updated.status === "running" ? "Cancellation requested; the worker will stop the scanner shortly." : "Scan job cancelled.");
      if (updated.status === "running") reload();
    } catch (err) {
      const status = err instanceof ApiError ? err.status : null;
      setCancelError(scanJobErrorMessage(status, err instanceof ApiError ? err.detail : null, "cancel"));
      if (status === 409) reload();
    } finally { setCancelBusy(false); }
  };

  const confirmRerun = async () => {
    if (!j || rerunBusy || !onRerun) return;
    setRerunBusy(true); setRerunError(null);
    try {
      const created = await rerunScanJob(j.id);
      setRerunOpen(false);
      onRerun(created);
    } catch (err) {
      setRerunError(rerunErrorMessage(err));
    } finally { setRerunBusy(false); }
  };

  const footer = j && (canCancel(j, user) || (onRerun && canRerun(j, user))) ? (
    <div className="flex flex-wrap gap-2">
      {onRerun && canRerun(j, user) && (
        <Button size="sm" variant="primary" onClick={() => { setRerunError(null); setRerunOpen(true); }}
                icon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}>Rerun as new job</Button>
      )}
      {canCancel(j, user) && <Button size="sm" variant="ghost" onClick={() => setCancelling(true)} icon={<Ban className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />}>Cancel job</Button>}
    </div>
  ) : undefined;

  const nextAction = (job: ScanJob): string => {
    switch (job.status) {
      case "queued": return "Queued, not executing. It runs only once a background worker claims it and re-validates the authorization; if the banner says no worker is available, it stays queued. Cancel it if it was queued by mistake.";
      case "running": return job.cancel_requested_at
        ? "Cancellation was requested; the worker stops the scanner at its next lease renewal (normally within 30 seconds)."
        : "Wait for the worker to finish; this view refreshes every 10 seconds. You can cancel it.";
      case "completed": return "Review the findings on the Vulnerabilities page (filter by this asset).";
      case "failed": return "Read the failure reason; fix the cause (authorization, profile, adapter) and queue a new job.";
      case "cancelled": return "Queue a new job if the scan is still needed.";
    }
  };

  return (
    <Drawer open onClose={onClose} size="lg" title={j ? `Scan job ${shortId(j.id)}` : "Scan job"} description={j ? `${projectName} · ${profileName(j.profile_id) ?? j.scanner} · ${moduleLabel[j.module]}` : undefined}
            footer={footer}>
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
              {outcomeText(job) && (
                <p className={`rounded-lg border px-3 py-2 text-xs ${job.outcome === "succeeded" ? "border-success/30 bg-success/10 text-success-fg" : job.outcome === "partial" || job.cancel_requested_at ? "border-warning/40 bg-warning/10 text-warning-fg" : "border-border text-text-muted"}`}>
                  <span className="font-medium">Outcome:</span> {outcomeText(job)}
                </p>
              )}
              {job.error_message && job.status !== "completed" && (
                <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg"><span className="font-medium">Failure reason:</span> {job.error_message}</p>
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
                  ["Findings", findingCountText(job)],
                  ["Requested by", job.requested_by_name ?? "—"],
                  ["Worker", job.worker_id ?? "—"],
                  ["Configuration", <ul className="space-y-0.5">{Object.entries(job.config).map(([k, v]) => <li key={k}><span className="text-text-dim">{k.replace(/_/g, " ")}:</span> {Array.isArray(v) ? v.join(", ") : String(v)}</li>)}</ul>],
                  ["Job id", <span className="font-mono text-text-dim">{job.id}</span>],
                ] as [string, ReactNode][]).map(([k, v]) => <div key={k} className="contents"><dt className="text-text-dim">{k}</dt><dd className="break-words text-text-main">{v}</dd></div>)}
              </dl>
              <p className="rounded-lg border border-border p-3 text-[11px] text-text-dim"><span className="font-medium text-text-muted">What next:</span> {nextAction(job)}</p>
              {extra?.(job)}
            </div>
          );
        }}
      </ResourceState>

      {j && onRerun && (
        <ConfirmDialog open={rerunOpen} title={`Rerun scan job ${shortId(j.id)}?`} confirmLabel="Queue rerun" busy={rerunBusy}
                       onConfirm={confirmRerun} onCancel={() => { setRerunOpen(false); setRerunError(null); }}>
          <p>A <strong>new</strong> job is queued with the same asset, profile and configuration. This job and its history are not changed.</p>
          <p className="mt-2">The server checks everything again now: the current authorization and approved scope, that the profile is enabled and
            supports the asset, that the asset's target is unchanged and, for OpenAPI checks, that the same specification is still current. If any
            of that differs, nothing is queued and you are told why.</p>
          {rerunError && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">{rerunError}</p>}
        </ConfirmDialog>
      )}

      {j && (
        <ConfirmDialog open={cancelling} title={`Cancel scan job ${shortId(j.id)}?`} tone="danger" confirmLabel="Cancel job" busy={cancelBusy}
                       onConfirm={confirmCancel} onCancel={() => { setCancelling(false); setCancelError(null); }}>
          {j.status === "running"
            ? <p>The job is running. The worker stops the scanner (its whole process tree) at its next lease renewal and records the job as cancelled; nothing from the partial run is stored. The request is recorded in the audit log.</p>
            : <p>The queued job is cancelled immediately and never runs. The cancellation is recorded in the audit log.</p>}
          <div className="mt-3">
            <FormField label="Reason (optional)">{(c) => <Textarea {...c} value={cancelReason} onChange={(e) => setCancelReason(e.target.value)} rows={2} maxLength={500} disabled={cancelBusy} />}</FormField>
          </div>
          {cancelError && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">{cancelError}</p>}
        </ConfirmDialog>
      )}
    </Drawer>
  );
}
