/**
 * Mobile Security Assessment (final-sprint Day 2): Android APK static analysis.
 *
 * Project (context) → Android mobile asset → upload or choose an APK →
 * backend authorization decision (mobile module) → queue a `mobile-static`
 * job with that APK → the worker sends it to the internal, network-isolated
 * MobSF v4.6.4 service → findings and history.
 *
 * Honest by construction: the page never claims a result the backend did not
 * record. Static analysis only; dynamic analysis is not implemented. iOS
 * (IPA) is not supported in this release. The execution summary (security
 * score, permission counts) lives in the admin-only audit trail, so other
 * roles see the findings, which include every dangerous permission.
 */
import { AlertTriangle, ExternalLink, FileUp, Play, RefreshCw, ShieldCheck, Smartphone, Trash2 } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { JobDetailDrawer } from "../components/scans/JobDetailDrawer";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { errorMessage, useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { MAX_ASSET_PAGE, getAssetAuthorizationStatus, listProjectAssets, type Asset } from "../services/assets";
import { can } from "../utils/permissions";
import { listAuditEvents } from "../services/auditEvents";
import { listFindings } from "../services/findings";
import { deleteMobileArtifact, listMobileArtifacts, uploadMobileArtifact, type MobileArtifact } from "../services/mobile";
import { MAX_JOB_PAGE, createScanJob, listProjectScanJobs, type ScanJob } from "../services/scanJobs";
import { listScanProfiles } from "../services/scanProfiles";
import { runExclusive } from "../utils/exclusive";
import { formatDateTime, severityLabel, shortId, statusLabel } from "../utils/findings";
import { MOBSF_SCANNER, androidAssets, apkFileProblem, formatBytes, isMobsfJob, mobileExecutionSummary, permissionFromTitle } from "../utils/mobile";
import { isTerminal, jobDuration, jobStatusLabel, outcomeText, scanJobErrorMessage } from "../utils/scans";

interface Props {
  selectedJobId: string | null;
  onSelectJob: (id: string | null) => void;
  onOpenProjects: () => void;
  onOpenAsset: (assetId: string) => void;
  onOpenAuthorization: (authorizationId: string) => void;
  onOpenFinding: (findingId: string) => void;
}

export function MobileAssessmentPage({ selectedJobId, onSelectJob, onOpenProjects, onOpenAsset, onOpenAuthorization, onOpenFinding }: Props) {
  const { user } = useAuth();
  const toast = useToast();
  const canSubmit = can(user?.role, "uploadArtifacts") && can(user?.role, "runScans");   // analyst or admin, as the backend
  const isAdmin = user?.role === "admin";
  const canDeleteArtifact = can(user?.role, "manageAssets");   // admin: DELETE /mobile-artifacts/{id}
  const { projectId, project } = useProject();
  const [assetId, setAssetId] = useState<string | null>(null);
  const [artifactId, setArtifactId] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [queueing, setQueueing] = useState(false);
  const [queueError, setQueueError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<MobileArtifact | null>(null);
  const inFlight = useRef(false);
  const fileInput = useRef<HTMLInputElement | null>(null);
  const refresh = () => setVersion((n) => n + 1);

  const assets = useResource(`assets:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });
  const profiles = useResource("scan-profiles:mobile", (signal) => listScanProfiles({ module: "mobile" }, signal), { keepPreviousOnReload: true });
  const jobs = useResource(`mobile-jobs:${projectId ?? ""}:${version}`, (signal) => listProjectScanJobs(projectId ?? "", { limit: MAX_JOB_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });
  const mobile = useMemo(() => androidAssets(assets.data ?? []), [assets.data]);
  const asset: Asset | null = mobile.find((a) => a.id === assetId) ?? null;
  const artifacts = useResource(`artifacts:${assetId ?? ""}:${version}`, (signal) => listMobileArtifacts(assetId ?? "", signal), { enabled: assetId !== null, keepPreviousOnReload: true });
  const decision = useResource(`mobile-decision:${assetId ?? ""}:${version}`, (signal) => getAssetAuthorizationStatus(assetId ?? "", "mobile", signal), { enabled: assetId !== null });
  const profile = (profiles.data ?? []).find((p) => p.scanner_adapter === MOBSF_SCANNER && p.is_enabled) ?? null;
  const artifact = (artifacts.data ?? []).find((a) => a.id === artifactId) ?? null;
  const approved = decision.data?.approved === true;
  const mobileJobs = useMemo(() => (jobs.data ?? []).filter(isMobsfJob), [jobs.data]);
  const assetById = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);

  const pickAsset = (id: string) => { setAssetId(id || null); setArtifactId(null); setUploadError(null); setQueueError(null); };

  const onFile = async (file: File | undefined) => {
    if (!file || !asset) return;
    setUploadError(null);
    let head: Uint8Array | null;
    try { head = new Uint8Array(await file.slice(0, 4).arrayBuffer()); } catch { head = null; }
    const problem = apkFileProblem(file, head);
    if (problem) { setUploadError(problem); return; }
    setUploading(true);
    try {
      const created = await uploadMobileArtifact(asset.id, file, file.name);
      toast.success(`Uploaded ${created.file_name} (${formatBytes(created.size_bytes)}).`, "Validated on the server: signature, structure and zip-bomb limits.");
      setArtifactId(created.id);
      refresh();
    } catch (err) {
      setUploadError(err instanceof ApiError ? err.message : errorMessage(err));
    } finally {
      setUploading(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  };

  const queue = () => {
    if (!projectId || !asset || !artifact || !profile || !approved || queueing) return;
    void runExclusive(inFlight, async () => {
      setQueueing(true); setQueueError(null);
      try {
        const job = await createScanJob(projectId, { asset_id: asset.id, profile_id: profile.id, artifact_id: artifact.id });
        toast.success(`Static analysis queued (${shortId(job.id)}).`, "It runs when the worker is available; MobSF analysis of a real app can take several minutes.");
        refresh();
        onSelectJob(job.id);
      } catch (err) {
        const status = err instanceof ApiError ? err.status : null;
        setQueueError(scanJobErrorMessage(status, err instanceof ApiError ? err.detail : null, "create"));
        decision.reload();
      } finally {
        setQueueing(false);
      }
    });
  };

  const removeArtifact = async () => {
    const a = deleting;
    setDeleting(null);
    if (!a) return;
    try {
      await deleteMobileArtifact(a.id);
      toast.success(`Deleted ${a.file_name}.`);
      if (artifactId === a.id) setArtifactId(null);
      refresh();
    } catch (err) {
      toast.error("APK not deleted", err instanceof ApiError ? err.message : errorMessage(err));
    }
  };

  const jobColumns: Column<ScanJob, "job" | "asset" | "status" | "outcome" | "queued" | "finished" | "error">[] = [
    { key: "job", header: "Job", className: "font-mono text-[11px]", render: (j) => <span className="text-text-main">{shortId(j.id)}</span> },
    { key: "asset", header: "App", className: "max-w-xs", render: (j) => { const a = assetById.get(j.asset_id); return a ? <><p className="truncate text-text-main">{a.name}</p><p className="truncate font-mono text-[11px] text-text-dim">{a.target}</p></> : <span className="font-mono text-[11px]">{shortId(j.asset_id)}</span>; } },
    { key: "status", header: "Status", render: (j) => <StatusBadge status={jobStatusLabel[j.status]} /> },
    { key: "outcome", header: "Outcome", hideBelow: "md", className: "text-text-muted", render: (j) => outcomeText(j) ?? "—" },
    { key: "queued", header: "Queued", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.queued_at ?? j.created_at) },
    { key: "finished", header: "Finished", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.finished_at) + (jobDuration(j) ? ` · ${jobDuration(j)}` : "") },
    { key: "error", header: "Error", hideBelow: "md", className: "max-w-xs", render: (j) => j.error_message ? <span className="line-clamp-2 text-critical-fg">{j.error_message}</span> : "—" },
  ];

  const header = (
    <div className="space-y-3">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Mobile Security Assessment</h2>
          <p className="mt-1 text-sm text-text-muted">Static analysis of Android apps (APK) with MobSF: manifest, permissions, code patterns, network security configuration and signing certificate.</p>
        </div>
        {projectId && <Button size="sm" variant="ghost" onClick={refresh} icon={<RefreshCw className={`h-3.5 w-3.5 ${jobs.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>}
      </div>
      <p className="flex items-start gap-2 rounded-lg border border-border bg-surface-card px-3 py-2 text-xs text-text-muted">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-success-fg" aria-hidden="true" />
        Static analysis only. The app is never installed or run, and MobSF has no network access. Upload only apps you are authorized to assess. iOS (IPA) and dynamic analysis are not part of this release.
      </p>
    </div>
  );

  if (!projectId) {
    return (
      <div className="space-y-4">{header}
        <Card><EmptyState icon={<Smartphone className="h-6 w-6" aria-hidden="true" />} title="No project selected" action={<Button size="sm" variant="primary" onClick={onOpenProjects}>Go to Projects</Button>}>Mobile assessments belong to a project. Set a current project first.</EmptyState></Card>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {header}

      {/* 1. App */}
      <Card>
        <CardHeader title="1. Android app" description={`Mobile application assets (platform android) of ${project?.name ?? "the project"}.`} />
        <div className="px-5 pb-5">
          <ResourceState state={assets.state} onRetry={assets.reload} compact isEmpty={() => mobile.length === 0}
                         empty={<EmptyState compact icon={<Smartphone className="h-6 w-6" aria-hidden="true" />} title="No Android app assets" action={<Button size="sm" variant="ghost" onClick={() => onOpenAsset("")}>Open Assets</Button>}>Register a “Mobile application” asset with platform Android (target = package name, e.g. com.example.app) on the Assets page.</EmptyState>}>
            {() => (
              <label className="flex flex-col gap-1 text-xs text-text-dim">App to assess
                <select value={assetId ?? ""} onChange={(e) => pickAsset(e.target.value)} className="rounded-lg border border-border bg-surface-base px-2.5 py-1.5 text-sm text-text-main" disabled={uploading || queueing}>
                  <option value="">Select an app…</option>
                  {mobile.map((a) => <option key={a.id} value={a.id}>{a.name} — {a.target}</option>)}
                </select>
              </label>
            )}
          </ResourceState>
        </div>
      </Card>

      {/* 2. APK */}
      {asset && (
        <Card>
          <CardHeader title="2. APK file" description="Upload the APK to analyse, or pick one uploaded earlier. The server validates the signature and structure and refuses zip bombs; the same file is stored once per app." />
          <div className="space-y-3 px-5 pb-5">
            {canSubmit && (
              <div className="flex flex-wrap items-center gap-3">
                <input ref={fileInput} type="file" accept=".apk,application/vnd.android.package-archive" className="hidden" aria-label="Choose APK file"
                       onChange={(e) => void onFile(e.target.files?.[0])} />
                <Button size="sm" variant="secondary" disabled={uploading} onClick={() => fileInput.current?.click()} icon={<FileUp className="h-3.5 w-3.5" aria-hidden="true" />}>
                  {uploading ? "Uploading and validating…" : "Upload APK"}
                </Button>
                <span className="text-[11px] text-text-dim">.apk only · up to 100 MiB</span>
              </div>
            )}
            {uploadError && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{uploadError}</p>}
            <ResourceState state={artifacts.state} onRetry={artifacts.reload} compact isEmpty={(rows) => rows.length === 0}
                           empty={<p className="text-xs text-text-dim">No APK uploaded for this app yet.</p>}>
              {(rows) => (
                <ul className="divide-y divide-border rounded-lg border border-border" aria-label="Uploaded APKs">
                  {rows.map((a) => (
                    <li key={a.id} className={`flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs ${a.id === artifactId ? "bg-primary/10" : ""}`}>
                      <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2">
                        <input type="radio" name="apk" checked={a.id === artifactId} onChange={() => setArtifactId(a.id)} />
                        <span className="min-w-0">
                          <span className="block truncate font-medium text-text-main">{a.file_name}</span>
                          <span className="block truncate font-mono text-[11px] text-text-dim">{formatBytes(a.size_bytes)} · {a.entry_count} entries · SHA-256 {a.sha256.slice(0, 16)}… · {formatDateTime(a.created_at)}</span>
                        </span>
                      </label>
                      {canDeleteArtifact && <Button size="sm" variant="ghost" aria-label={`Delete ${a.file_name}`} onClick={() => setDeleting(a)} icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />} />}
                    </li>
                  ))}
                </ul>
              )}
            </ResourceState>
          </div>
        </Card>
      )}

      {/* 3. Authorization + queue */}
      {asset && (
        <Card>
          <CardHeader title="3. Authorization and analysis" description="The backend's decision for this app and the mobile module. It is checked again when the worker starts the job." />
          <div className="space-y-3 px-5 pb-5 text-xs">
            <ResourceState state={decision.state} onRetry={decision.reload} compact>
              {(d) => (
                <div className={`rounded-lg border px-3 py-2 ${d.approved ? "border-success/40 bg-success/10 text-success-fg" : "border-warning/40 bg-warning/10 text-warning-fg"}`}>
                  <p className="font-medium">{d.approved ? `Approved under ${d.authorization_reference ?? "an authorization"} (approval v${d.approval_version ?? "?"})` : "Not approved for mobile assessment"}</p>
                  <p className="mt-0.5">{d.detail}</p>
                  {d.authorization_id && <button type="button" className="mt-1 inline-flex items-center gap-1 text-primary hover:underline" onClick={() => onOpenAuthorization(d.authorization_id ?? "")}>Open authorization <ExternalLink className="h-3 w-3" aria-hidden="true" /></button>}
                </div>
              )}
            </ResourceState>
            {!profile && profiles.state.kind === "ready" && <p className="flex items-center gap-2 text-warning-fg"><AlertTriangle className="h-4 w-4" aria-hidden="true" />No enabled mobile static-analysis profile is available.</p>}
            {queueError && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-critical-fg">{queueError}</p>}
            {canSubmit ? (
              <div className="flex flex-wrap items-center gap-3">
                <Button size="sm" variant="primary" disabled={!approved || !artifact || !profile || queueing} onClick={queue} icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}>
                  {queueing ? "Queueing…" : "Start static analysis"}
                </Button>
                <span className="text-text-dim">{!artifact ? "Choose an uploaded APK first." : !approved ? "Blocked by the authorization decision above." : `Analyses ${artifact.file_name} with ${profile?.name ?? "MobSF"}.`}</span>
              </div>
            ) : <p className="text-text-dim">Analysts and administrators can start analyses; your role can view results only.</p>}
          </div>
        </Card>
      )}

      {/* History */}
      <Card>
        <CardHeader title="Mobile analysis history" description="Mobile-module jobs of this project. Status, outcome and errors come from the backend; there is no progress percentage." />
        <ResourceState state={jobs.state} onRetry={refresh} loading={<LoadingState>Loading jobs…</LoadingState>} isEmpty={() => mobileJobs.length === 0}
                       empty={<EmptyState compact title="No mobile analyses yet">{canSubmit ? "Upload an APK and start an analysis above." : "You will see analyses here once they are run."}</EmptyState>}>
          {() => <Table rows={mobileJobs} columns={jobColumns} rowKey={(j) => j.id} caption="Mobile analysis jobs" selectedKey={selectedJobId} onRowClick={(j) => onSelectJob(j.id)} />}
        </ResourceState>
      </Card>

      {selectedJobId && (
        <JobDetailDrawer id={selectedJobId} version={version} assetName={(id) => assetById.get(id)} profileName={(id) => (profiles.data ?? []).find((p) => p.id === id)?.name ?? null}
                         projectName={project?.name ?? "project"} onClose={() => onSelectJob(null)} onOpenAsset={onOpenAsset} onOpenAuthorization={onOpenAuthorization}
                         onChanged={(m) => { toast.success(m); refresh(); }}
                         extra={(job) => <MobileResults job={job} isAdmin={isAdmin} onOpenFinding={onOpenFinding} />} />
      )}

      <ConfirmDialog open={deleting !== null} title={deleting ? `Delete ${deleting.file_name}?` : ""} tone="danger" confirmLabel="Delete APK"
                     onConfirm={() => void removeArtifact()} onCancel={() => setDeleting(null)}>
        <p>The uploaded file is removed. Past analyses and their findings stay; the job history keeps a reference to a deleted APK. Files used by a queued or running analysis cannot be deleted.</p>
      </ConfirmDialog>
    </div>
  );
}

/** Results for one job: admin summary (audit trail) + MobSF findings of the app. */
function MobileResults({ job, isAdmin, onOpenFinding }: { job: ScanJob; isAdmin: boolean; onOpenFinding: (id: string) => void }) {
  const terminal = isTerminal(job.status);
  const summary = useResource(`mobile-summary:${job.id}:${job.status}`, (signal) => listAuditEvents({ scan_job_id: job.id, event_type: "execution.completed", limit: 1 }, signal),
                              { enabled: isAdmin && terminal });
  const findings = useResource(`mobile-findings:${job.asset_id}:${job.status}`, (signal) => listFindings({ project_id: job.project_id, asset_id: job.asset_id, scanner: MOBSF_SCANNER, sort: "severity", order: "desc", limit: 100 }, signal),
                               { enabled: terminal });
  if (!terminal) return <p className="rounded-lg border border-border p-3 text-xs text-text-muted">Results appear when the analysis finishes. Refresh to update the status.</p>;
  const items = findings.data?.items ?? [];
  const permissions = items.map((f) => permissionFromTitle(f.title)).filter((p): p is string => p !== null);
  return (
    <div className="space-y-3 text-xs">
      {isAdmin && (
        <section className="rounded-lg border border-border p-3" aria-labelledby="mobile-summary-title">
          <h4 id="mobile-summary-title" className="font-semibold text-text-main">Security summary</h4>
          <ResourceState state={summary.state} onRetry={summary.reload} compact isEmpty={(rows) => rows.length === 0}
                         empty={<p className="mt-1 text-text-dim">No completed-analysis summary for this job (it did not complete successfully).</p>}>
            {(rows) => (
              <dl className="mt-2 grid grid-cols-[10rem_1fr] gap-x-3 gap-y-1">
                {mobileExecutionSummary(rows[0].metadata).map((r) => <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd className={r.value.startsWith("INCOMPLETE") ? "text-warning-fg" : "text-text-main"}>{r.value}</dd></div>)}
              </dl>
            )}
          </ResourceState>
        </section>
      )}
      <section className="rounded-lg border border-border p-3" aria-labelledby="mobile-perm-title">
        <h4 id="mobile-perm-title" className="font-semibold text-text-main">Dangerous permissions</h4>
        {findings.state.kind === "ready" && (permissions.length
          ? <ul className="mt-1 flex flex-wrap gap-1">{permissions.map((p) => <li key={p} className="rounded bg-surface-base px-1.5 py-0.5 font-mono text-[11px] text-warning-fg">{p}</li>)}</ul>
          : <p className="mt-1 text-text-dim">None reported for this app.</p>)}
      </section>
      <section className="rounded-lg border border-border p-3" aria-labelledby="mobile-findings-title">
        <h4 id="mobile-findings-title" className="font-semibold text-text-main">MobSF findings for this app{findings.data ? ` (${findings.data.total})` : ""}</h4>
        <p className="mt-0.5 text-[11px] text-text-dim">All MobSF findings recorded for this app across analyses (deduplicated; each analysis adds an occurrence).</p>
        <ResourceState state={findings.state} onRetry={findings.reload} compact isEmpty={() => items.length === 0} empty={<p className="mt-1 text-text-dim">No findings recorded.</p>}>
          {() => (
            <ul className="mt-2 divide-y divide-border rounded-lg border border-border">
              {items.map((f) => (
                <li key={f.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
                  <span className="min-w-0"><span className="block truncate text-text-main">{f.title}</span><span className="block truncate text-[11px] text-text-dim">{f.location ?? "—"} · {statusLabel[f.status]}</span></span>
                  <span className="flex shrink-0 items-center gap-1"><SeverityBadge severity={severityLabel[f.severity]} />
                    <Button size="sm" variant="ghost" aria-label={`Open finding ${f.title}`} onClick={() => onOpenFinding(f.id)} icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />} /></span>
                </li>
              ))}
            </ul>
          )}
        </ResourceState>
      </section>
    </div>
  );
}
