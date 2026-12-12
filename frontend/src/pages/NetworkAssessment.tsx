/**
 * Network Security Assessment (Day 21, Option A — frontend only).
 *
 * Project (context) → network asset → Nmap profile → backend authorization
 * decision → configuration & warnings → confirmation → `POST /projects/{id}/scan-jobs`.
 * Every eligibility answer is the server's; the page never decides scope,
 * never writes `is_in_scope`, never sends Nmap arguments. A queued job runs
 * only when a separately started worker claims it. The history below is the
 * project's job list filtered client-side to the network module (the API has
 * no module filter); the detail drawer is shared with Scan History and gains
 * the honest results section (retention limitation, Nmap-derived findings,
 * admin-only execution summary).
 */
import { AlertTriangle, Network, Play, RefreshCw, ShieldCheck } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { GreenboneImportCard } from "../components/network/GreenboneImportCard";
import { NetworkAssessmentConfirmation } from "../components/network/NetworkAssessmentConfirmation";
import { NetworkAssetSelector, type DecisionMap } from "../components/network/NetworkAssetSelector";
import { NetworkAuthorizationReview } from "../components/network/NetworkAuthorizationReview";
import { NetworkResultsNotice } from "../components/network/NetworkResultsNotice";
import { NmapProfileSelector } from "../components/network/NmapProfileSelector";
import { JobDetailDrawer } from "../components/scans/JobDetailDrawer";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { MAX_ASSET_PAGE, getAssetAuthorizationStatus, listProjectAssets, type Asset } from "../services/assets";
import { can } from "../utils/permissions";
import { MAX_JOB_PAGE, createScanJob, listProjectScanJobs, type ScanJob } from "../services/scanJobs";
import { listScanProfiles, type ScanProfile } from "../services/scanProfiles";
import { runExclusive } from "../utils/exclusive";
import { formatDateTime, shortId } from "../utils/findings";
import { NMAP_FIXED_RESTRICTIONS, RANGE_SCOPE_WARNING, describeNmapConfig, isNmapJob, networkAssets, nmapProfiles, rangeWarning } from "../utils/network";
import { jobDuration, jobStatusLabel, scanJobErrorMessage } from "../utils/scans";

/** Decisions are fetched per asset; cap the fan-out for very large projects. */
const MAX_DECISIONS = 100;

interface Props {
  selectedJobId: string | null;
  onSelectJob: (id: string | null) => void;
  onOpenProjects: () => void;
  onOpenAsset: (assetId: string) => void;
  onOpenAuthorization: (authorizationId: string) => void;
  onOpenFinding: (findingId: string) => void;
  onOpenFindings: () => void;
}

export function NetworkAssessmentPage({ selectedJobId, onSelectJob, onOpenProjects, onOpenAsset, onOpenAuthorization, onOpenFinding, onOpenFindings }: Props) {
  const { user } = useAuth();
  const toast = useToast();
  const canSubmit = can(user?.role, "runScans");   // analyst or admin — the guard POST /projects/{id}/scan-jobs uses
  const { projectId, project } = useProject();
  const [assetId, setAssetId] = useState<string | null>(null);
  const [profileId, setProfileId] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  // Synchronous re-entry guard: two clicks in one tick both see the stale `busy` state.
  const inFlight = useRef(false);

  const assets = useResource(`assets:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });
  const profiles = useResource("scan-profiles:network", (signal) => listScanProfiles({ module: "network" }, signal), { keepPreviousOnReload: true });
  const jobs = useResource(`net-jobs:${projectId ?? ""}:${version}`, (signal) => listProjectScanJobs(projectId ?? "", { limit: MAX_JOB_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });

  const netAssets = useMemo(() => networkAssets(assets.data ?? []), [assets.data]);
  const decisionIds = useMemo(() => netAssets.slice(0, MAX_DECISIONS).map((a) => a.id), [netAssets]);
  const decisions = useResource<DecisionMap>(
    `net-decisions:${projectId ?? ""}:${decisionIds.join(",")}:${version}`,
    async (signal) => Object.fromEntries((await Promise.all(decisionIds.map((id) => getAssetAuthorizationStatus(id, "network", signal)))).map((d) => [d.asset_id, d])),
    { enabled: projectId !== null && assets.state.kind === "ready", keepPreviousOnReload: true },
  );

  const asset: Asset | null = useMemo(() => netAssets.find((a) => a.id === assetId) ?? null, [netAssets, assetId]);
  const eligibleProfiles = useMemo(() => nmapProfiles(profiles.data ?? [], asset?.asset_type ?? null), [profiles.data, asset]);
  const profile: ScanProfile | null = useMemo(() => eligibleProfiles.find((p) => p.id === profileId) ?? null, [eligibleProfiles, profileId]);
  const decision = asset ? decisions.data?.[asset.id] ?? null : null;
  const approved = decision?.approved === true;

  const warnings = useMemo(() => {
    if (!asset) return [];
    const w: string[] = [];
    if (asset.asset_type === "network_range") w.push(RANGE_SCOPE_WARNING);
    const size = rangeWarning(asset);
    if (size) w.push(size);
    if (profile && !profile.adapter_implemented) w.push("This profile's scanner is registered but not implemented in this release; the server will not queue it.");
    return w;
  }, [asset, profile]);

  const nmapJobs = useMemo(() => (jobs.data ?? []).filter(isNmapJob), [jobs.data]);
  const assetById = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);
  const profileById = useMemo(() => new Map((profiles.data ?? []).map((p) => [p.id, p])), [profiles.data]);
  const refresh = () => setVersion((n) => n + 1);

  const pickAsset = (a: Asset) => { setAssetId(a.id); setProfileId(null); setSubmitError(null); };
  const pickProfile = (p: ScanProfile) => { setProfileId(p.id); setSubmitError(null); };

  const submit = () => {
    if (!projectId || !asset || !profile || !decision?.approved || busy) return;   // no duplicate POST
    void runExclusive(inFlight, async () => {
      setBusy(true); setSubmitError(null);
      try {
        const job = await createScanJob(projectId, { asset_id: asset.id, profile_id: profile.id });
        setConfirming(false);
        toast.success(`Network assessment queued (${shortId(job.id)}), status "${job.status}".`, "It runs only when a worker is available and re-validates the authorization first.");
        refresh();
        onSelectJob(job.id);
      } catch (err) {
        const status = err instanceof ApiError ? err.status : null;
        const detail = err instanceof ApiError ? err.detail : null;
        setSubmitError(scanJobErrorMessage(status, detail, "create"));
        if (status === 409 || status === 422) decisions.reload();   // show the server's current view
      } finally {
        setBusy(false);
      }
    });
  };

  const jobColumns: Column<ScanJob, "job" | "asset" | "profile" | "status" | "queued" | "started" | "finished" | "error">[] = [
    { key: "job", header: "Job", className: "font-mono text-[11px]", render: (j) => <span className="text-text-main">{shortId(j.id)}</span> },
    { key: "asset", header: "Asset", className: "max-w-xs", render: (j) => { const a = assetById.get(j.asset_id); return a ? <><p className="truncate text-text-main">{a.name}</p><p className="truncate font-mono text-[11px] text-text-dim">{a.target}</p></> : <span className="font-mono text-[11px] text-text-dim">{shortId(j.asset_id)}</span>; } },
    { key: "profile", header: "Profile", hideBelow: "md", className: "text-text-muted", render: (j) => profileById.get(j.profile_id ?? "")?.name ?? j.scanner },
    { key: "status", header: "Status", render: (j) => <StatusBadge status={jobStatusLabel[j.status]} /> },
    { key: "queued", header: "Created", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.queued_at ?? j.created_at) },
    { key: "started", header: "Started", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.started_at) },
    { key: "finished", header: "Finished", hideBelow: "xl", className: "whitespace-nowrap text-text-muted", render: (j) => j.cancelled_at ? `${formatDateTime(j.cancelled_at)} (cancelled)` : (formatDateTime(j.finished_at) + (jobDuration(j) ? ` · ${jobDuration(j)}` : "")) },
    { key: "error", header: "Error", hideBelow: "md", className: "max-w-xs text-text-muted", render: (j) => j.error_message ? <span className="line-clamp-2 text-critical-fg">{j.error_message}</span> : "—" },
  ];

  const header = (
    <div className="space-y-3">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Network Security Assessment</h2>
          <p className="mt-1 text-sm text-text-muted">Perform controlled network discovery and identify selected security-related exposures using the configured Nmap assessment profile.</p>
        </div>
        {projectId && <Button size="sm" variant="ghost" onClick={refresh} icon={<RefreshCw className={`h-3.5 w-3.5 ${jobs.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>}
      </div>
      <p className="flex items-start gap-2 rounded-lg border border-border bg-surface-card px-3 py-2 text-xs text-text-muted">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-success-fg" aria-hidden="true" />
        Only assets explicitly covered by an active, approved authorization may be assessed. The backend decides eligibility when the job is queued and again when a worker picks it up; this page shows those decisions and cannot override them.
      </p>
    </div>
  );

  if (!projectId) {
    return (
      <div className="space-y-4">{header}
        <Card><EmptyState icon={<Network className="h-6 w-6" aria-hidden="true" />} title="No project selected" action={<Button size="sm" variant="primary" onClick={onOpenProjects}>Go to Projects</Button>}>Network assessments belong to a project. Pick one in the project switcher, or open a project and choose “Open in context”.</EmptyState></Card>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {header}

      {/* 1. Asset */}
      <Card>
        <CardHeader title="1. Network asset" description={`Domain, IP address and network-range assets of ${project?.name ?? "the project"}. Authorization is the backend's decision for the network module.`} />
        <ResourceState state={assets.state} onRetry={assets.reload} loading={<LoadingState>Loading assets…</LoadingState>} isEmpty={() => netAssets.length === 0}
                       empty={<EmptyState compact icon={<Network className="h-6 w-6" aria-hidden="true" />} title="No network assets" action={<Button size="sm" variant="ghost" onClick={() => onOpenAsset("")}>Open Assets</Button>}>Register a domain, IP address or network range on the Assets page first.</EmptyState>}>
          {() => (
            <>
              {netAssets.length > MAX_DECISIONS && <p className="px-5 pt-2 text-xs text-text-dim">Authorization is evaluated for the first {MAX_DECISIONS} assets; select an asset to evaluate it.</p>}
              <NetworkAssetSelector assets={netAssets} decisions={decisions.data ?? null} decisionsError={decisions.state.kind === "error" ? decisions.state.message : null} selectedId={assetId} onSelect={pickAsset} disabled={busy} />
            </>
          )}
        </ResourceState>
      </Card>

      {/* 2. Profile */}
      {asset && (
        <Card>
          <CardHeader title="2. Nmap profile" description="Enabled network profiles whose supported asset types (as reported by the server) include this asset's type. Profiles are platform-defined and cannot be edited here." />
          <div className="px-5 pb-5">
            <ResourceState state={profiles.state} onRetry={profiles.reload} compact>
              {() => <NmapProfileSelector profiles={eligibleProfiles} assetType={asset.asset_type} selectedId={profileId} onSelect={pickProfile} disabled={busy} />}
            </ResourceState>
          </div>
        </Card>
      )}

      {/* Optional: import a Greenbone report for the selected, approved asset (2026-11-26). */}
      {asset && projectId && can(user?.role, "importResults") && decision && (
        <GreenboneImportCard projectId={projectId} asset={asset} approved={decision.approved}
                             onImported={() => { toast.success("Greenbone report imported", asset.name); refresh(); }}
                             onOpenJob={onSelectJob} />
      )}

      {/* 3. Authorization */}
      {asset && profile && (
        <Card>
          <CardHeader title="3. Authorization review" description="Decision returned by the backend for this asset and the network module." />
          <div className="px-5 pb-5">
            {decisions.state.kind === "error" ? <p role="alert" className="text-xs text-critical-fg">Could not load the decision: {decisions.state.message}</p>
              : decision ? <NetworkAuthorizationReview decision={decision} onOpenAuthorization={onOpenAuthorization} />
              : <LoadingState>Evaluating authorization…</LoadingState>}
          </div>
        </Card>
      )}

      {/* 4. Configuration, restrictions, warnings */}
      {asset && profile && (
        <Card>
          <CardHeader title="4. Assessment configuration" description="What the worker will run, translated from the profile. No argument can be added or changed from this page." />
          <div className="grid gap-4 px-5 pb-5 md:grid-cols-2">
            <dl className="grid grid-cols-[8.5rem_1fr] gap-x-3 gap-y-1.5 text-xs" aria-label="Nmap configuration">
              {describeNmapConfig(profile.config).map((r) => <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd className="text-text-main">{r.value}<span className="block text-[11px] text-text-dim">{r.note}</span></dd></div>)}
            </dl>
            <div>
              <h4 className="text-xs font-medium text-text-main">Fixed by the platform</h4>
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-text-dim">{NMAP_FIXED_RESTRICTIONS.map((r) => <li key={r}>{r}</li>)}</ul>
            </div>
          </div>
          {warnings.length > 0 && (
            <ul className="space-y-2 px-5 pb-5" aria-label="Warnings">
              {warnings.map((w) => <li key={w} className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-fg"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />{w}</li>)}
            </ul>
          )}
          <div className="flex flex-wrap items-center gap-3 border-t border-border px-5 py-3">
            {canSubmit
              ? <Button size="sm" variant="primary" disabled={!approved || busy} onClick={() => { setSubmitError(null); setConfirming(true); }} icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}>Review and queue assessment</Button>
              : <p className="text-xs text-text-dim">Analysts and administrators can queue assessments; your role can view this page only.</p>}
            {canSubmit && !approved && decision && <p className="text-xs text-warning-fg">Blocked by the authorization decision above.</p>}
          </div>
        </Card>
      )}

      {/* History */}
      <Card>
        <CardHeader title="Network assessment history" description="Network-module jobs of this project (from the project's scan jobs, filtered to the network module here). Status and times come from the backend; there is no progress percentage." />
        <ResourceState state={jobs.state} onRetry={refresh} loading={<LoadingState>Loading jobs…</LoadingState>} isEmpty={() => nmapJobs.length === 0}
                       empty={<EmptyState compact title="No network assessments yet">{canSubmit ? "Queue one above against an approved network asset." : "Analysts and administrators queue assessments; you will see them here."}</EmptyState>}>
          {() => <Table rows={nmapJobs} columns={jobColumns} rowKey={(j) => j.id} caption="Network assessment jobs" selectedKey={selectedJobId} onRowClick={(j) => onSelectJob(j.id)} />}
        </ResourceState>
      </Card>

      {selectedJobId && (
        <JobDetailDrawer id={selectedJobId} version={version} assetName={(id) => assetById.get(id)} profileName={(id) => profileById.get(id ?? "")?.name ?? null}
                         projectName={project?.name ?? "project"} onClose={() => onSelectJob(null)} onOpenAsset={onOpenAsset} onOpenAuthorization={onOpenAuthorization}
                         onChanged={(m) => { toast.success(m); refresh(); }}
                         extra={(job) => (
                           <>
                             <section aria-labelledby="net-config-title" className="rounded-lg border border-border p-3 text-xs">
                               <h4 id="net-config-title" className="font-semibold text-text-main">Nmap configuration (effective, as stored on the job)</h4>
                               <dl className="mt-2 grid grid-cols-[8.5rem_1fr] gap-x-3 gap-y-1">
                                 {describeNmapConfig(job.config).map((r) => <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd className="text-text-main">{r.value} <span className="text-text-dim">— {r.note}</span></dd></div>)}
                               </dl>
                             </section>
                             <NetworkResultsNotice job={job} onOpenFinding={onOpenFinding} onOpenFindings={onOpenFindings} />
                           </>
                         )} />
      )}

      {confirming && asset && profile && decision && (
        <NetworkAssessmentConfirmation open projectName={project?.name ?? "project"} asset={asset} profile={profile} decision={decision} warnings={warnings}
                                       busy={busy} error={submitError} onConfirm={submit} onCancel={() => { if (!busy) { setConfirming(false); setSubmitError(null); } }} />
      )}
    </div>
  );
}
