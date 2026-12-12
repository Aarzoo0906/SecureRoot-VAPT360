/**
 * Web / API Security Assessment (Day 22) — one page driven by scanner
 * descriptors (`utils/assessment.ts`): OWASP ZAP baseline (web_application)
 * and Nuclei allowlisted templates (api).
 *
 * Project (context) → scanner → compatible asset with the backend's decision
 * → profile from the server → capabilities, configuration and warnings →
 * confirmation → `POST /projects/{id}/scan-jobs {asset_id, profile_id}`.
 * The page never decides scope, never sends scanner options, never starts
 * anything: a queued job runs only when a separately started worker claims it.
 * History = the project's jobs filtered client-side to the scanner's module.
 */
import { AlertTriangle, Globe, Play, RefreshCw, ShieldCheck } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { AssessmentConfirmation } from "../components/assessment/AssessmentConfirmation";
import { AssessmentResults } from "../components/assessment/AssessmentResults";
import { ScannerCapabilityPanel } from "../components/assessment/ScannerCapabilityPanel";
import { ScannerPicker } from "../components/assessment/ScannerPicker";
import { NetworkAuthorizationReview } from "../components/network/NetworkAuthorizationReview";
import { SpecificationStatusNote } from "../components/specifications/SpecificationStatusNote";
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
import { MAX_ASSET_PAGE, getAssetAuthorizationStatus, listProjectAssets, type Asset, type AssetAuthorizationStatus } from "../services/assets";
import { can } from "../utils/permissions";
import { MAX_JOB_PAGE, createScanJob, listProjectScanJobs, type ScanJob } from "../services/scanJobs";
import { listScanProfiles, type ScanProfile } from "../services/scanProfiles";
import { SCANNERS, compatibleAssets, compatibleProfiles, descriptorForJob, descriptorForPage, isDescriptorJob, privateTargetWarning, submissionBlockers, submissionBody, type ScannerDescriptor } from "../utils/assessment";
import { assetTypeLabel, decisionLabel } from "../utils/assets";
import { runExclusive } from "../utils/exclusive";
import { formatDateTime, shortId } from "../utils/findings";
import { jobDuration, jobStatusLabel, scanJobErrorMessage } from "../utils/scans";

const MAX_DECISIONS = 100;

interface Props {
  page: "web-security" | "api-security";
  selectedJobId: string | null;
  onSelectJob: (id: string | null) => void;
  onOpenProjects: () => void;
  onOpenAssets: () => void;
  onOpenAsset: (assetId: string) => void;
  onOpenAuthorization: (authorizationId: string) => void;
  onOpenFindings: () => void;
}

/** Remounts the body when the sidebar page (web ↔ api) or the project changes, so every selection resets. */
export function ScannerAssessmentPage(props: Props) {
  const { projectId } = useProject();
  return <AssessmentBody key={`${props.page}:${projectId ?? ""}`} {...props} />;
}

function AssessmentBody({ page, selectedJobId, onSelectJob, onOpenProjects, onOpenAssets, onOpenAsset, onOpenAuthorization, onOpenFindings }: Props) {
  const { user } = useAuth();
  const toast = useToast();
  const canSubmit = can(user?.role, "runScans");   // analyst or admin — the guard of POST /projects/{id}/scan-jobs
  const { projectId, project } = useProject();
  const [scanner, setScanner] = useState<ScannerDescriptor>(() => descriptorForPage(page));
  const [assetId, setAssetId] = useState<string | null>(null);
  const [profileId, setProfileId] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  const inFlight = useRef(false);

  const assets = useResource(`assets:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });
  const profiles = useResource(`scan-profiles:${scanner.module}`, (signal) => listScanProfiles({ module: scanner.module }, signal), { keepPreviousOnReload: true });
  const jobs = useResource(`jobs:${projectId ?? ""}:${version}`, (signal) => listProjectScanJobs(projectId ?? "", { limit: MAX_JOB_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });

  const eligibleAssets = useMemo(() => compatibleAssets(scanner, assets.data ?? []), [scanner, assets.data]);
  const decisionIds = useMemo(() => eligibleAssets.slice(0, MAX_DECISIONS).map((a) => a.id), [eligibleAssets]);
  const decisions = useResource<Record<string, AssetAuthorizationStatus>>(
    `decisions:${scanner.module}:${projectId ?? ""}:${decisionIds.join(",")}:${version}`,
    async (signal) => Object.fromEntries((await Promise.all(decisionIds.map((id) => getAssetAuthorizationStatus(id, scanner.module, signal)))).map((d) => [d.asset_id, d])),
    { enabled: projectId !== null && assets.state.kind === "ready", keepPreviousOnReload: true },
  );

  const asset: Asset | null = useMemo(() => eligibleAssets.find((a) => a.id === assetId) ?? null, [eligibleAssets, assetId]);
  const eligibleProfiles = useMemo(() => compatibleProfiles(scanner, profiles.data ?? [], asset?.asset_type ?? null), [scanner, profiles.data, asset]);
  const profile: ScanProfile | null = useMemo(() => eligibleProfiles.find((p) => p.id === profileId) ?? null, [eligibleProfiles, profileId]);
  const decision = asset ? decisions.data?.[asset.id] ?? null : null;
  const approved = decision ? decision.approved : null;

  const warnings = useMemo(() => {
    const w = [...scanner.warnings];
    const pt = asset ? privateTargetWarning(asset.target) : null;
    if (pt) w.push(pt);
    if (profile && !profile.adapter_implemented) w.push("This profile's scanner is registered but not implemented in this release; the server will not queue it.");
    return w;
  }, [scanner, asset, profile]);
  const blockers = submissionBlockers({ projectId, asset, profile, approved, acknowledged: true, canSubmit });

  const scannerJobs = useMemo(() => (jobs.data ?? []).filter((j) => isDescriptorJob(scanner, j)), [jobs.data, scanner]);
  const assetById = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);
  const profileById = useMemo(() => new Map((profiles.data ?? []).map((p) => [p.id, p])), [profiles.data]);
  const refresh = () => setVersion((n) => n + 1);

  const pickScanner = (d: ScannerDescriptor) => { if (d.key !== scanner.key) { setScanner(d); setAssetId(null); setProfileId(null); setSubmitError(null); } };
  const pickAsset = (a: Asset) => { setAssetId(a.id); setProfileId(null); setSubmitError(null); };
  const pickProfile = (p: ScanProfile) => { setProfileId(p.id); setSubmitError(null); };

  const submit = () => {
    if (!projectId || !asset || !profile || approved !== true || busy) return;
    void runExclusive(inFlight, async () => {
      setBusy(true); setSubmitError(null);
      try {
        const job = await createScanJob(projectId, submissionBody(asset, profile));
        setConfirming(false);
        toast.success(`${scanner.shortName} assessment queued (${shortId(job.id)}), status "${job.status}".`, "It runs only when a worker is available and re-validates the authorization first.");
        refresh();
        onSelectJob(job.id);
      } catch (err) {
        const status = err instanceof ApiError ? err.status : null;
        const detail = err instanceof ApiError ? err.detail : null;
        setSubmitError(scanJobErrorMessage(status, detail, "create"));
        if (status === 409 || status === 422) decisions.reload();
      } finally {
        setBusy(false);
      }
    });
  };

  const assetColumns: Column<Asset, "asset" | "type" | "authorization">[] = [
    { key: "asset", header: "Asset", className: "max-w-md", render: (a) => <><p className="truncate text-text-main">{a.name}</p><p className="truncate font-mono text-[11px] text-text-dim">{a.target}</p></> },
    { key: "type", header: "Type", hideBelow: "sm", className: "text-text-muted", render: (a) => assetTypeLabel[a.asset_type] },
    { key: "authorization", header: `Authorization (backend, module ${scanner.module})`, render: (a) => {
      if (decisions.state.kind === "error") return <span className="text-xs text-critical-fg">unavailable</span>;
      const d = decisions.data?.[a.id];
      if (!d) return <span className="text-xs text-text-dim">evaluating…</span>;
      return <span className={`text-xs ${d.approved ? "text-success-fg" : "text-warning-fg"}`}>{decisionLabel[d.reason] ?? d.reason}{d.authorization_reference && <span className="font-mono text-text-dim"> · {d.authorization_reference}</span>}</span>;
    } },
  ];
  const jobColumns: Column<ScanJob, "job" | "asset" | "profile" | "status" | "queued" | "started" | "finished" | "error">[] = [
    { key: "job", header: "Job", className: "font-mono text-[11px]", render: (j) => <span className="text-text-main">{shortId(j.id)}</span> },
    { key: "asset", header: "Asset", className: "max-w-xs", render: (j) => { const a = assetById.get(j.asset_id); return a ? <><p className="truncate text-text-main">{a.name}</p><p className="truncate font-mono text-[11px] text-text-dim">{a.target}</p></> : <span className="font-mono text-[11px] text-text-dim">{shortId(j.asset_id)}</span>; } },
    { key: "profile", header: "Profile", hideBelow: "md", className: "text-text-muted", render: (j) => profileById.get(j.profile_id ?? "")?.name ?? j.scanner },
    { key: "status", header: "Status", render: (j) => <StatusBadge status={jobStatusLabel[j.status]} /> },
    { key: "queued", header: "Created", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.queued_at ?? j.created_at) },
    { key: "started", header: "Started", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.started_at) },
    { key: "finished", header: "Finished", hideBelow: "xl", className: "whitespace-nowrap text-text-muted", render: (j) => j.cancelled_at ? `${formatDateTime(j.cancelled_at)} (cancelled)` : formatDateTime(j.finished_at) + (jobDuration(j) ? ` · ${jobDuration(j)}` : "") },
    { key: "error", header: "Error", hideBelow: "md", className: "max-w-xs text-text-muted", render: (j) => j.error_message ? <span className="line-clamp-2 text-critical-fg">{j.error_message}</span> : "—" },
  ];

  const title = page === "web-security" ? "Web Security Assessment" : "API Security Assessment";
  const header = (
    <div className="space-y-3">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">{title}</h2>
          <p className="mt-1 text-sm text-text-muted">{page === "web-security"
            ? "Passive baseline assessment of an approved web application with OWASP ZAP: bounded crawl of the origin subtree, passive checks only."
            : "Allowlisted Nuclei template checks against an approved API base URL: three low-impact HTTP templates through the scanner egress proxy."}</p>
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
        <Card><EmptyState icon={<Globe className="h-6 w-6" aria-hidden="true" />} title="No project selected" action={<Button size="sm" variant="primary" onClick={onOpenProjects}>Go to Projects</Button>}>Assessments belong to a project. Pick one in the project switcher, or open a project and choose “Open in context”.</EmptyState></Card>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {header}

      <Card>
        <CardHeader title="1. Scanner" description="Distinct integrations with different asset types and limits. The profile offered below is the server's." />
        <div className="px-5 pb-5"><ScannerPicker scanners={SCANNERS} selected={scanner} onSelect={pickScanner} disabled={busy} /></div>
      </Card>

      <Card>
        <CardHeader title={`2. ${scanner.assetTypes.map((t) => assetTypeLabel[t]).join(" / ")} asset`} description={`Assets of ${project?.name ?? "the project"} compatible with ${scanner.title}. Other asset types are not offered. Authorization is the backend's decision for module "${scanner.module}".`} />
        <ResourceState state={assets.state} onRetry={assets.reload} loading={<LoadingState>Loading assets…</LoadingState>} isEmpty={() => eligibleAssets.length === 0}
                       empty={<EmptyState compact icon={<Globe className="h-6 w-6" aria-hidden="true" />} title={`No ${scanner.assetTypes.map((t) => assetTypeLabel[t].toLowerCase()).join("/")} assets`} action={<Button size="sm" variant="ghost" onClick={onOpenAssets}>Open Assets</Button>}>Register one on the Assets page first; the Assets page shows the server's authorization decision per module.</EmptyState>}>
          {() => (
            <div className={busy ? "pointer-events-none opacity-60" : ""}>
              {eligibleAssets.length > MAX_DECISIONS && <p className="px-5 pt-2 text-xs text-text-dim">Authorization is evaluated for the first {MAX_DECISIONS} assets.</p>}
              <Table rows={eligibleAssets} columns={assetColumns} rowKey={(a) => a.id} caption={`Compatible assets for ${scanner.title}`} selectedKey={assetId} onRowClick={pickAsset} dense />
              {decisions.state.kind === "error" && <p role="alert" className="px-5 py-2 text-xs text-critical-fg">Authorization status could not be loaded: {decisions.state.message}</p>}
            </div>
          )}
        </ResourceState>
      </Card>

      {asset && (
        <Card>
          <CardHeader title="3. Scan profile" description={`Enabled ${scanner.module} profiles run by ${scanner.scanner} whose supported asset types (as reported by the server) include ${assetTypeLabel[asset.asset_type].toLowerCase()}.`} />
          <div className="px-5 pb-5">
            <ResourceState state={profiles.state} onRetry={profiles.reload} compact>
              {() => eligibleProfiles.length === 0
                ? <p className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs text-warning-fg">The server lists no enabled {scanner.module} profile for {assetTypeLabel[asset.asset_type].toLowerCase()} assets with adapter {scanner.scanner}.</p>
                : (
                  <ul className="grid gap-3 md:grid-cols-2" aria-label="Scan profiles">
                    {eligibleProfiles.map((p) => (
                      <li key={p.id}>
                        <button type="button" onClick={() => pickProfile(p)} disabled={busy} aria-pressed={p.id === profileId}
                                className={`flex h-full w-full flex-col rounded-card border p-4 text-left transition-colors hover:border-primary/50 ${p.id === profileId ? "border-primary/60 bg-primary/5" : "border-border bg-surface-base/40"}`}>
                          <div className="flex items-start justify-between gap-2"><span className="text-sm font-semibold text-text-main">{p.name}</span><StatusBadge status={p.adapter_implemented ? "Integrated" : "Planned"} /></div>
                          <p className="mt-1 text-[11px] text-text-dim"><span className="font-mono">{p.key}</span> · adapter <span className="font-mono">{p.scanner_adapter}</span></p>
                          {p.description && <p className="mt-2 text-xs text-text-muted">{p.description}</p>}
                          <dl className="mt-3 grid grid-cols-[9rem_1fr] gap-x-2 gap-y-0.5 text-[11px]">
                            {scanner.describeConfig(p.config).map((r) => <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd className="text-text-main">{r.value}</dd></div>)}
                          </dl>
                          <p className="mt-2 text-[11px] text-text-dim">Asset types (server): {p.supported_asset_types.map((t) => assetTypeLabel[t as Asset["asset_type"]] ?? t).join(", ")}</p>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
            </ResourceState>
          </div>
        </Card>
      )}

      {asset && profile && (
        <Card>
          <CardHeader title="4. Authorization review" description={`Decision returned by the backend for this asset and module "${scanner.module}".`} />
          <div className="px-5 pb-5">
            {decisions.state.kind === "error" ? <p role="alert" className="text-xs text-critical-fg">Could not load the decision: {decisions.state.message}</p>
              : decision ? <NetworkAuthorizationReview decision={decision} onOpenAuthorization={onOpenAuthorization} module={scanner.module} />
              : <LoadingState>Evaluating authorization…</LoadingState>}
          </div>
        </Card>
      )}

      {asset && profile && (
        <Card>
          <CardHeader title={`5. ${scanner.title}: behaviour, restrictions and configuration`} description="What the worker will run, as described by the adapter. No option can be added or changed from this page." />
          <div className="space-y-4 px-5 pb-5">
            <ScannerCapabilityPanel scanner={scanner} profile={profile} warnings={warnings} />
            {scanner.module === "api" && <SpecificationStatusNote asset={asset} scannerKey={scanner.key} onOpenAsset={onOpenAsset} />}
          </div>
          <div className="flex flex-wrap items-center gap-3 border-t border-border px-5 py-3">
            {canSubmit
              ? <Button size="sm" variant="primary" disabled={blockers.length > 0 || busy} onClick={() => { setSubmitError(null); setConfirming(true); }} icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}>Review and queue assessment</Button>
              : <p className="text-xs text-text-dim">Analysts and administrators can queue assessments; your role can view this page only.</p>}
            {canSubmit && blockers.length > 0 && <p className="flex items-center gap-1 text-xs text-warning-fg"><AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />{blockers[0]}</p>}
          </div>
        </Card>
      )}

      <Card>
        <CardHeader title={`${scanner.shortName} assessment history`} description={`${scanner.module} jobs of this project (from the project's scan jobs, filtered here). Status and times come from the backend; there is no progress percentage.`} />
        <ResourceState state={jobs.state} onRetry={refresh} loading={<LoadingState>Loading jobs…</LoadingState>} isEmpty={() => scannerJobs.length === 0}
                       empty={<EmptyState compact title={`No ${scanner.shortName} assessments yet`}>{canSubmit ? "Queue one above against an approved asset." : "Analysts and administrators queue assessments; you will see them here."}</EmptyState>}>
          {() => <Table rows={scannerJobs} columns={jobColumns} rowKey={(j) => j.id} caption={`${scanner.shortName} assessment jobs`} selectedKey={selectedJobId} onRowClick={(j) => onSelectJob(j.id)} />}
        </ResourceState>
      </Card>

      {selectedJobId && (
        <JobDetailDrawer id={selectedJobId} version={version} assetName={(id) => assetById.get(id)} profileName={(id) => profileById.get(id ?? "")?.name ?? null}
                         projectName={project?.name ?? "project"} onClose={() => onSelectJob(null)} onOpenAsset={onOpenAsset} onOpenAuthorization={onOpenAuthorization}
                         onChanged={(m) => { toast.success(m); refresh(); }}
                         extra={(job) => {
                           const d = descriptorForJob(job) ?? scanner;
                           return (
                             <>
                               <section aria-labelledby="job-config-title" className="rounded-lg border border-border p-3 text-xs">
                                 <h4 id="job-config-title" className="font-semibold text-text-main">{d.shortName} configuration (effective, as stored on the job)</h4>
                                 <dl className="mt-2 grid grid-cols-[9rem_1fr] gap-x-3 gap-y-1">
                                   {d.describeConfig(job.config).map((r) => <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd className="text-text-main">{r.value} <span className="text-text-dim">— {r.note}</span></dd></div>)}
                                 </dl>
                               </section>
                               <AssessmentResults scanner={d} job={job} onOpenFindings={onOpenFindings} />
                             </>
                           );
                         }} />
      )}

      {confirming && asset && profile && decision && (
        <AssessmentConfirmation open scanner={scanner} projectName={project?.name ?? "project"} asset={asset} profile={profile} decision={decision} warnings={warnings}
                                busy={busy} error={submitError} onConfirm={submit} onCancel={() => { if (!busy) { setConfirming(false); setSubmitError(null); } }} />
      )}
    </div>
  );
}
