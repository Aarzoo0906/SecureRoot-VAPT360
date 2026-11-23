/**
 * Scan History (Day 20, extended Day 26): project-scoped job list with
 * server-side filters (status, asset, module, scanner, requester, queue
 * date), ordering, pagination with a server total (`X-Total-Count`), the
 * shared job detail drawer (`components/scans/JobDetailDrawer`) with a safe
 * rerun, and an assessment comparison for completed jobs.
 */
import { History, Play, RefreshCw, X } from "lucide-react";
import { useMemo, useState } from "react";
import { JobComparison } from "../components/scans/JobComparison";
import { JobDetailDrawer } from "../components/scans/JobDetailDrawer";
import { ScanJobForm } from "../components/scans/ScanJobForm";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { FilterSelect, controlClass } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ACTIVE_SCAN_MODULES, MAX_ASSET_PAGE, listProjectAssets, type ScanModule } from "../services/assets";
import { canChangeFindings } from "../services/auth";
import { SCAN_JOB_STATUSES, searchProjectScanJobs, type ScanJob, type ScanJobStatus } from "../services/scanJobs";
import { listScanProfiles } from "../services/scanProfiles";
import { formatDateTime, shortId } from "../utils/findings";
import {
  DEFAULT_HISTORY_FILTERS, HISTORY_PAGE, findingCountText, historyFilterError, historyParams, isFiltered, type HistoryFilters,
} from "../utils/scanHistory";
import { jobDuration, jobStatusLabel, moduleLabel } from "../utils/scans";

interface Props {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  onOpenProjects: () => void;
  onOpenAsset: (assetId: string) => void;
  onOpenAuthorization: (authorizationId: string) => void;
  /** Day 26: open a finding from a comparison. */
  onOpenFinding?: (findingId: string) => void;
}

const MODULES: readonly ScanModule[] = ACTIVE_SCAN_MODULES;

export function ScanJobsPage({ selectedId, onSelect, onOpenProjects, onOpenAsset, onOpenAuthorization, onOpenFinding }: Props) {
  const { user } = useAuth();
  const toast = useToast();
  const canQueue = canChangeFindings(user);
  const { projectId, project } = useProject();
  const [filters, setFilters] = useState<HistoryFilters>(DEFAULT_HISTORY_FILTERS);
  const [offset, setOffset] = useState(0);
  const [queueing, setQueueing] = useState(false);
  const [version, setVersion] = useState(0);

  const filterError = historyFilterError(filters);
  const params = historyParams(filters, user?.id ?? null, offset);
  const jobs = useResource(`scan-history:${projectId ?? ""}:${JSON.stringify(params)}:${version}`,
    (signal) => searchProjectScanJobs(projectId ?? "", params, signal), { enabled: projectId !== null && !filterError, keepPreviousOnReload: true });
  const assets = useResource(`assets:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal), { enabled: projectId !== null, keepPreviousOnReload: true });
  const profiles = useResource("scan-profiles-all", (signal) => listScanProfiles({ include_disabled: true }, signal), { keepPreviousOnReload: true });
  const assetById = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);
  const profileById = useMemo(() => new Map((profiles.data ?? []).map((p) => [p.id, p])), [profiles.data]);
  const scanners = useMemo(() => [...new Set((profiles.data ?? []).map((p) => p.scanner_adapter))].sort(), [profiles.data]);
  const refresh = () => setVersion((n) => n + 1);
  const update = (patch: Partial<HistoryFilters>) => { setFilters((f) => ({ ...f, ...patch })); setOffset(0); };

  const columns: Column<ScanJob, "job" | "asset" | "profile" | "status" | "queued" | "duration" | "findings" | "by">[] = [
    { key: "job", header: "Job", className: "font-mono text-[11px]", render: (j) => <span className="text-text-main">{shortId(j.id)}</span> },
    { key: "asset", header: "Asset", className: "max-w-xs", render: (j) => { const a = assetById.get(j.asset_id); return a ? <><p className="truncate text-text-main">{a.name}</p><p className="truncate font-mono text-[11px] text-text-dim">{a.target}</p></> : <span className="font-mono text-[11px] text-text-dim">{shortId(j.asset_id)}</span>; } },
    { key: "profile", header: "Profile", hideBelow: "md", className: "text-text-muted", render: (j) => `${j.profile_name ?? profileById.get(j.profile_id ?? "")?.name ?? j.scanner} · ${moduleLabel[j.module]}` },
    { key: "status", header: "Status", render: (j) => <StatusBadge status={jobStatusLabel[j.status]} /> },
    { key: "queued", header: "Queued", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (j) => formatDateTime(j.queued_at ?? j.created_at) },
    { key: "duration", header: "Run time", hideBelow: "sm", className: "text-text-muted", render: (j) => jobDuration(j) ?? "—" },
    { key: "findings", header: "Findings", hideBelow: "md", className: "text-text-muted", render: (j) => findingCountText(j) },
    { key: "by", header: "Requested by", hideBelow: "xl", className: "text-text-muted", render: (j) => j.requested_by_name ?? "—" },
  ];

  const header = (
    <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-text-main">Scan History</h2>
        <p className="mt-1 text-sm text-text-muted">{project ? <>Scan jobs of <span className="text-text-main">{project.name}</span>. Open a completed job to compare it with an earlier scan or rerun it.</> : "Scan jobs of one project. Choose a project in the switcher above."}</p>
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

  const page = jobs.data;
  return (
    <div className="space-y-4">
      {header}
      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-3">
          <FilterSelect<ScanJobStatus> label="Status" value={filters.statuses[0] ?? ""} onChange={(v) => update({ statuses: v ? [v] : [] })}
                                       placeholder="All statuses" options={SCAN_JOB_STATUSES.map((s) => ({ value: s, label: jobStatusLabel[s] }))} />
          <FilterSelect label="Asset" value={filters.assetId} onChange={(v) => update({ assetId: v })} placeholder="All assets"
                        options={(assets.data ?? []).map((a) => ({ value: a.id, label: a.name }))} />
          <FilterSelect<ScanModule> label="Module" value={filters.module} onChange={(v) => update({ module: v })} placeholder="All modules"
                                    options={MODULES.map((m) => ({ value: m, label: moduleLabel[m] }))} />
          <FilterSelect label="Scanner" value={filters.scanner} onChange={(v) => update({ scanner: v })} placeholder="All scanners"
                        options={scanners.map((s) => ({ value: s, label: s }))} />
          <label className="flex flex-col gap-1 text-[11px] text-text-dim">Queued from
            <input type="date" value={filters.from} onChange={(e) => update({ from: e.target.value })} className={`${controlClass} w-40`} aria-invalid={Boolean(filterError)} />
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-text-dim">to
            <input type="date" value={filters.to} onChange={(e) => update({ to: e.target.value })} className={`${controlClass} w-40`} aria-invalid={Boolean(filterError)} />
          </label>
          <FilterSelect<"desc" | "asc"> label="Order" value={filters.order} onChange={(v) => v && update({ order: v })}
                                        options={[{ value: "desc", label: "Newest first" }, { value: "asc", label: "Oldest first" }]} />
          <label className="flex items-center gap-1.5 pb-1.5 text-xs text-text-main">
            <input type="checkbox" checked={filters.mineOnly} onChange={(e) => update({ mineOnly: e.target.checked })} /> Only my jobs
          </label>
          {isFiltered(filters) && (
            <Button size="sm" variant="ghost" onClick={() => { setFilters(DEFAULT_HISTORY_FILTERS); setOffset(0); }}
                    icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Clear filters</Button>
          )}
        </div>
        {filterError && <p role="alert" className="px-5 pb-3 text-xs text-red-300">{filterError}</p>}
        {!filterError && (
          <ResourceState state={jobs.state} onRetry={refresh} loading={<LoadingState>Loading scan history…</LoadingState>} isEmpty={(r) => r.items.length === 0}
                         empty={<EmptyState icon={<History className="h-6 w-6" aria-hidden="true" />} title={isFiltered(filters) ? "No jobs match these filters" : "No scan jobs yet"}
                                            action={isFiltered(filters) ? <Button size="sm" variant="ghost" onClick={() => setFilters(DEFAULT_HISTORY_FILTERS)}>Clear filters</Button> : canQueue && <Button size="sm" variant="primary" onClick={() => setQueueing(true)}>Queue the first scan job</Button>}>
                           {canQueue ? "Jobs are queued against an approved asset with a scan profile." : "Analysts and administrators queue jobs; you will see them here."}
                         </EmptyState>}>
            {(r) => <Table rows={r.items} columns={columns} rowKey={(j) => j.id} caption="Scan jobs" selectedKey={selectedId} onRowClick={(j) => onSelect(j.id)} />}
          </ResourceState>
        )}
        {page && !filterError && <Pagination total={page.total} limit={HISTORY_PAGE} offset={offset} onOffsetChange={setOffset} noun="scan jobs" />}
      </Card>

      {selectedId && (
        <JobDetailDrawer id={selectedId} version={version} assetName={(id) => assetById.get(id)} profileName={(id) => profileById.get(id ?? "")?.name ?? null}
                         projectName={project?.name ?? "project"} onClose={() => onSelect(null)} onOpenAsset={onOpenAsset} onOpenAuthorization={onOpenAuthorization}
                         onChanged={(m) => { toast.success(m); refresh(); }}
                         onRerun={canQueue ? (created) => { toast.success("Rerun queued", `New job ${shortId(created.id)}; the original job is unchanged.`); refresh(); onSelect(created.id); } : undefined}
                         extra={(job) => job.status === "completed" && onOpenFinding
                           ? <JobComparison job={job} projectId={projectId} onOpenFinding={onOpenFinding} /> : null} />
      )}
      {queueing && <ScanJobForm onClose={() => setQueueing(false)} onOpenProjects={onOpenProjects} onQueued={(job) => { setQueueing(false); refresh(); onSelect(job.id); }} />}
    </div>
  );
}
