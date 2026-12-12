/**
 * PDF reports (Day 25; stored reports 2026-11-23). Project (from the shared
 * project context) → options → review the scope (server-side counts) →
 * generate → download.
 *
 * The browser never builds the report: it sends validated options to
 * `POST /projects/{id}/reports/pdf` and saves the bytes. Generation is for
 * analysts and Organisation Admins (the backend enforces it). Every generated
 * report is now stored: "Report history" lists the project's reports for
 * every member (viewers included) with downloads (410 = expired by the
 * retention policy, said plainly); Organisation Admins also get
 * "All organisation reports" with date filters.
 */
import { Download, FileText, RefreshCw } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { Pill } from "../components/admin/AdminUi";
import { Table, type Column } from "../components/ui/Table";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { controlClass } from "../components/ui/FormField";
import { EmptyState, ErrorState, LoadingState, ResourceState } from "../components/ui/States";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { errorMessage, useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { MAX_ASSET_PAGE, listProjectAssets, type Asset } from "../services/assets";
import { can } from "../utils/permissions";
import {
  CLASSIFICATIONS, downloadStoredReport, generateReportPdf, listOrganizationReports, listProjectReports, listReportFrameworks, previewReport,
  type Classification, type FrameworkCatalogueEntry, type ReportRecord, type ReportScopePreview, type SupplyChainPreview,
} from "../services/reports";
import { isOrgAdmin } from "../utils/roles";
import {
  formatBytes, organizationReportQuery, reportBadge, reportDownloadError, reportModulesFromParameters, sortReportsNewestFirst,
  validateReportDateFilter, type ReportDateFilter,
} from "../utils/reportHistory";
import { saveBlob } from "../utils/download";
import { formatDateTime, severityLabel, statusLabel } from "../utils/findings";
import {
  ALL_MODULES, ALL_SEVERITIES, ALL_STATUSES, FRAMEWORK_GROUP_LABELS, MODULE_LABELS, buildReportRequest, defaultReportOptions, describeOptions, hasErrors,
  safeDownloadName, supplyChainPreviewRows, toggle, validateReportOptions, type ReportOptions,
} from "../utils/reports";

interface Props {
  onOpenProjects: () => void;
}

const friendly = (error: unknown): string => {
  if (error instanceof ApiError) {
    if (error.status === 403) return "Your role cannot generate reports. Ask an analyst or administrator.";
    if (error.status === 404) return "This project no longer exists or is not available.";
    if (error.status === 503) return "PDF rendering is not available on the server. Ask an administrator to install the PDF components.";
  }
  return errorMessage(error);
};

export function ReportsPage({ onOpenProjects }: Props) {
  const { user } = useAuth();
  const { projectId, project } = useProject();
  const canGenerate = can(user?.role, "generateReports");
  const admin = isOrgAdmin(user?.role);
  // Bumped after a successful generation so the history shows the new report.
  const [historyVersion, setHistoryVersion] = useState(0);

  return (
    <Shell>
      {!projectId || !project ? (
        <Card>
          <EmptyState>
            Select a project to build its report and see its report history.
            <div className="mt-3"><Button size="sm" onClick={onOpenProjects}>Choose a project</Button></div>
          </EmptyState>
        </Card>
      ) : (
        <>
          {canGenerate ? (
            <ReportBuilder key={projectId} projectId={projectId} projectName={project.name} onGenerated={() => setHistoryVersion((n) => n + 1)} />
          ) : (
            <Card>
              <EmptyState compact>
                Generating reports is available to Security Analysts and Organisation Admins. You can download the reports already generated for this project below.
              </EmptyState>
            </Card>
          )}
          <ReportHistory key={`history:${projectId}`} projectId={projectId} projectName={project.name} version={historyVersion} />
        </>
      )}
      {admin && <OrganizationReports currentProjectId={projectId} version={historyVersion} />}
    </Shell>
  );
}

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <div className="space-y-4">
      <div>
        <h2 className="page-title">Reports</h2>
        <p className="mt-1 text-sm text-text-muted">
          Vulnerability assessment PDF built on the server from this project's findings, evidence and review records.
        </p>
      </div>
      {children}
    </div>
  );
}

function ReportBuilder({ projectId, projectName, onGenerated }: { projectId: string; projectName: string; onGenerated: () => void }) {
  const toast = useToast();
  const assets = useResource<Asset[]>(`report-assets:${projectId}`, (signal) => listProjectAssets(projectId, { limit: MAX_ASSET_PAGE }, signal));
  const frameworks = useResource<FrameworkCatalogueEntry[]>("report-frameworks", (signal) => listReportFrameworks(signal));
  const [options, setOptions] = useState<ReportOptions>(defaultReportOptions);
  const [preview, setPreview] = useState<{ key: string; data: ReportScopePreview } | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlight = useRef(false);

  const errors = useMemo(() => validateReportOptions(options), [options]);
  const body = useMemo(() => buildReportRequest(options), [options]);
  const key = JSON.stringify(body);
  const current = preview && preview.key === key ? preview.data : null;
  const assetList = assets.state.kind === "ready" ? assets.state.data : [];

  const update = (patch: Partial<ReportOptions>) => { setOptions((o) => ({ ...o, ...patch })); setError(null); };

  const runPreview = async () => {
    if (hasErrors(errors)) return;
    setPreviewing(true);
    setError(null);
    try {
      setPreview({ key, data: await previewReport(projectId, body) });
    } catch (err) {
      setError(friendly(err));
    } finally {
      setPreviewing(false);
    }
  };

  const generate = async () => {
    if (hasErrors(errors) || inFlight.current) return;
    inFlight.current = true;
    setGenerating(true);
    setError(null);
    try {
      const report = await generateReportPdf(projectId, body);
      const name = safeDownloadName(report.filename, projectName);
      saveBlob(report.blob, name);
      toast.success("Report generated", `${name}${report.reportId ? ` · ${report.reportId}` : ""}`);
      onGenerated();
    } catch (err) {
      const message = friendly(err);
      setError(message);
      toast.error("Report not generated", message);
    } finally {
      inFlight.current = false;
      setGenerating(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
      <Card className="xl:col-span-2">
        <CardHeader title="Report options" description={`Project: ${projectName}`} />
        <div className="space-y-5 px-5 py-4">
          <Group label="Severities" error={errors.severities}>
            <div className="flex flex-wrap gap-3" role="group" aria-label="Severities">
              {ALL_SEVERITIES.map((s) => (
                <label key={s} className="flex items-center gap-1.5 text-xs text-text-main">
                  <input type="checkbox" checked={options.severities.includes(s)} onChange={() => update({ severities: toggle(options.severities, s) })} />
                  {severityLabel[s]}
                </label>
              ))}
            </div>
          </Group>

          <Group label="Finding statuses" error={errors.statuses} hint="Untick Resolved or False positive to leave them out.">
            <div className="flex flex-wrap gap-3" role="group" aria-label="Statuses">
              {ALL_STATUSES.map((s) => (
                <label key={s} className="flex items-center gap-1.5 text-xs text-text-main">
                  <input type="checkbox" checked={options.statuses.includes(s)} onChange={() => update({ statuses: toggle(options.statuses, s) })} />
                  {statusLabel[s]}
                </label>
              ))}
            </div>
          </Group>

          <Group label="Assessment categories" error={errors.modules} hint="Only findings from the selected categories are included.">
            <div className="flex flex-wrap gap-3" role="group" aria-label="Assessment categories">
              {ALL_MODULES.map((m) => (
                <label key={m} className="flex items-center gap-1.5 text-xs text-text-main">
                  <input type="checkbox" checked={options.modules.includes(m)} onChange={() => update({ modules: toggle(options.modules, m) })} />
                  {MODULE_LABELS[m]}
                </label>
              ))}
            </div>
          </Group>

          <Group label="Assets" error={errors.assets}>
            <div className="space-y-2">
              <label className="flex items-center gap-1.5 text-xs text-text-main">
                <input type="checkbox" checked={options.assetIds === null}
                       onChange={(e) => update({ assetIds: e.target.checked ? null : assetList.map((a) => a.id) })} />
                All assets in the project
              </label>
              {assets.state.kind === "loading" && <LoadingState compact>Loading assets…</LoadingState>}
              {assets.state.kind === "error" && <ErrorState inline message={assets.state.message} onRetry={assets.reload} />}
              {options.assetIds !== null && assets.state.kind === "ready" && (
                assetList.length === 0 ? <p className="text-xs text-text-dim">This project has no assets.</p> : (
                  <ul className="max-h-48 space-y-1 overflow-auto rounded-lg border border-border p-2">
                    {assetList.map((a) => (
                      <li key={a.id}>
                        <label className="flex min-w-0 items-center gap-1.5 text-xs text-text-main">
                          <input type="checkbox" checked={options.assetIds!.includes(a.id)}
                                 onChange={() => update({ assetIds: toggle(options.assetIds ?? [], a.id) })} />
                          <span className="truncate">{a.name}</span>
                          <span className="truncate font-mono text-[11px] text-text-dim">{a.target}</span>
                        </label>
                      </li>
                    ))}
                  </ul>
                )
              )}
            </div>
          </Group>

          <Group label="Detection window (optional)" error={errors.dates}
                     hint="Findings present in the window: first detected on or before the end, last detected on or after the start.">
            <div className="flex flex-wrap items-center gap-2">
              <input type="date" aria-label="From" value={options.detectedFrom} max={options.detectedTo || undefined}
                     onChange={(e) => update({ detectedFrom: e.target.value })} className={`${controlClass} w-44`} />
              <span className="text-xs text-text-dim">to</span>
              <input type="date" aria-label="To" value={options.detectedTo} min={options.detectedFrom || undefined}
                     onChange={(e) => update({ detectedTo: e.target.value })} className={`${controlClass} w-44`} />
            </div>
          </Group>

          <Group label="Include">
            <div className="flex flex-wrap gap-4">
              {([["includeEvidence", "Evidence excerpts (redacted)"], ["includeComments", "Analyst comments"],
                 ["includeStatusHistory", "Status history"]] as const).map(([k, label]) => (
                <label key={k} className="flex items-center gap-1.5 text-xs text-text-main">
                  <input type="checkbox" checked={options[k]} onChange={(e) => update({ [k]: e.target.checked } as Partial<ReportOptions>)} />
                  {label}
                </label>
              ))}
            </div>
          </Group>

          <Group label="Framework and compliance mapping" error={errors.frameworks}
                 hint="Indicative cross-reference by CWE to published categories and controls. Not an audit opinion or a statement of compliance.">
            <div className="space-y-2">
              <label className="flex items-center gap-1.5 text-xs text-text-main">
                <input type="checkbox" checked={options.includeFrameworkMapping}
                       onChange={(e) => update({ includeFrameworkMapping: e.target.checked })} />
                Include the mapping section
              </label>
              {options.includeFrameworkMapping && frameworks.data && (
                <>
                  <label className="flex items-center gap-1.5 text-xs text-text-main">
                    <input type="checkbox" checked={options.frameworks === null}
                           onChange={(e) => update({ frameworks: e.target.checked ? null : frameworks.data!.map((f) => f.key) })} />
                    All frameworks
                  </label>
                  {options.frameworks !== null && (Object.keys(FRAMEWORK_GROUP_LABELS) as (keyof typeof FRAMEWORK_GROUP_LABELS)[]).map((g) => {
                    const rows = frameworks.data!.filter((f) => f.group === g);
                    return rows.length === 0 ? null : (
                      <div key={g} role="group" aria-label={FRAMEWORK_GROUP_LABELS[g]}>
                        <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-text-dim">{FRAMEWORK_GROUP_LABELS[g]}</p>
                        <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                          {rows.map((f) => (
                            <label key={f.key} className="flex items-center gap-1.5 text-xs text-text-main">
                              <input type="checkbox" checked={options.frameworks!.includes(f.key)}
                                     onChange={() => update({ frameworks: toggle(options.frameworks!, f.key) })} />
                              {f.name}
                            </label>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                </>
              )}
              {options.includeFrameworkMapping && frameworks.state.kind === "error" && (
                <p className="text-xs text-text-dim">The framework list could not be loaded; the report will include every framework.</p>
              )}
            </div>
          </Group>

          <Group label="Classification">
            <select value={options.classification} aria-label="Classification"
                    onChange={(e) => update({ classification: e.target.value as Classification })} className={`${controlClass} w-48`}>
              {CLASSIFICATIONS.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </Group>
        </div>
      </Card>

      <Card>
        <CardHeader title="Scope and generation"
                    action={<Button size="sm" variant="ghost" onClick={runPreview} disabled={previewing || hasErrors(errors)}
                                    icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}>{previewing ? "Checking…" : "Review scope"}</Button>} />
        <div className="space-y-4 px-5 py-4 text-xs">
          <ul className="space-y-1 text-text-muted">
            {describeOptions(options, assetList.length).map((line) => <li key={line}>{line}</li>)}
          </ul>

          {!current && !previewing && (
            <p className="text-text-dim">{preview ? "Options changed since the last review." : "Review the scope to see what the report will contain."}</p>
          )}
          {previewing && <LoadingState compact>Counting findings…</LoadingState>}
          {current && <ScopeSummary data={current} />}

          {error && <p role="alert" className="text-critical-fg">{error}</p>}

          <Button variant="primary" onClick={generate} disabled={generating || hasErrors(errors) || Boolean(current?.too_large)}
                  icon={generating ? <FileText className="h-4 w-4 animate-pulse" aria-hidden="true" /> : <Download className="h-4 w-4" aria-hidden="true" />}>
            {generating ? "Generating PDF…" : "Generate PDF"}
          </Button>
          {generating && <p role="status" className="text-text-dim">Large reports can take up to a minute. Keep this page open.</p>}
          <p className="text-[11px] text-text-dim">
            The PDF is generated on the server and kept there under the retention policy, so it appears in the report history below. Its generation is recorded in the audit log.
          </p>
        </div>
      </Card>
    </div>
  );
}

/** Labelled group of controls (checkbox sets, date pairs): fieldset + legend. */
function Group({ label, hint, error, children }: { label: string; hint?: string; error?: string; children: React.ReactNode }) {
  return (
    <fieldset className="space-y-1.5" aria-invalid={error ? true : undefined}>
      <legend className="mb-1 text-xs font-semibold text-text-main">{label}</legend>
      {children}
      {hint && <p className="text-[11px] text-text-dim">{hint}</p>}
      {error && <p role="alert" className="text-[11px] text-critical-fg">{error}</p>}
    </fieldset>
  );
}

function ScopeSummary({ data }: { data: ReportScopePreview }) {
  return (
    <div className="space-y-2 rounded-lg border border-border p-3" aria-live="polite">
      <p className="text-text-main"><span className="text-lg font-semibold">{data.finding_count}</span> finding(s) for {data.client_name} · {data.project_name}</p>
      {data.too_large && (
        <p role="alert" className="text-warning-fg">More than {data.max_findings} findings match. Narrow the options before generating.</p>
      )}
      {data.finding_count === 0 && (
        <p className="text-warning-fg">No findings match. The report will say so; it will not describe the assets as secure.</p>
      )}
      {(data.excluded_by_category ?? 0) > 0 && (
        <p className="text-warning-fg">
          {data.excluded_by_category} finding(s) match the other options but are outside the selected categories and will not be
          included. The report states this count.
        </p>
      )}
      <dl className="grid grid-cols-2 gap-x-3 gap-y-0.5">
        {ALL_SEVERITIES.map((s) => (
          <div key={s} className="contents"><dt className="text-text-dim">{severityLabel[s]}</dt><dd className="text-right text-text-main">{data.by_severity[s] ?? 0}</dd></div>
        ))}
      </dl>
      <p className="text-text-dim">
        Assets: {data.assets_selected} of {data.assets_in_project} selected · {data.assets_in_authorized_scope} authorized · {data.assets_assessed} assessed
        ({data.completed_scan_jobs} completed scan job(s)).
      </p>
      <p className="text-text-dim">
        Scan period: {data.scan_period_start ? `${formatDateTime(data.scan_period_start)} – ${formatDateTime(data.scan_period_end)}` : "no completed scan in scope"}
      </p>
      {data.supply_chain && <SupplyChainSummary data={data.supply_chain} />}
    </div>
  );
}

/** Informational: vulnerability intelligence is reported beside formal findings, never added to them. */
function SupplyChainSummary({ data }: { data: SupplyChainPreview }) {
  const rows = supplyChainPreviewRows(data);
  return (
    <section aria-label="Software supply chain intelligence" className="space-y-1 border-t border-border pt-2">
      <p className="font-medium text-text-main">Software supply chain intelligence (included separately)</p>
      <dl className="grid grid-cols-2 gap-x-3 gap-y-0.5">
        {rows.map(([label, value]) => (
          <div key={label} className="contents"><dt className="text-text-dim">{label}</dt><dd className="text-right text-text-main">{value}</dd></div>
        ))}
      </dl>
      <p className="text-text-dim">
        Vulnerability matches are listed in their own sections and are not counted as findings unless an analyst promoted them.
        The combined figure is a record count, not a count of unique vulnerabilities.
      </p>
      {!data.analysis_available && (
        <p className="text-warning-fg">No completed SBOM vulnerability analysis: the report will state that components were not assessed.</p>
      )}
      {data.severity_filter_applies && (
        <p className="text-warning-fg">The severity filter also applies to vulnerability records; excluded records are counted in the report.</p>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- stored reports

/** Download one stored report through the authenticated binary helper; 410 is reported honestly. */
function useReportDownload() {
  const toast = useToast();
  const [downloading, setDownloading] = useState<string | null>(null);
  const [expiredIds, setExpiredIds] = useState<ReadonlySet<string>>(new Set());
  const download = async (r: ReportRecord, fallbackName: string) => {
    if (downloading) return;
    setDownloading(r.id);
    try {
      const res = await downloadStoredReport(r.id);
      saveBlob(res.blob, safeDownloadName(res.filename ?? r.filename, fallbackName));
    } catch (err) {
      if (err instanceof ApiError && err.status === 410) setExpiredIds((ids) => new Set(ids).add(r.id));
      toast.error("Download failed", reportDownloadError(err));
    } finally {
      setDownloading(null);
    }
  };
  return { download, downloading, expiredIds };
}

type ReportDownload = ReturnType<typeof useReportDownload>;

function reportColumns(dl: ReportDownload, fallbackName: (r: ReportRecord) => string, currentProjectId: string | null = null): Column<ReportRecord>[] {
  return [
    { key: "report", header: "Report", render: (r) => (
      <span className="block min-w-0">
        <span className="block truncate font-medium text-text-main">{r.title}</span>
        <span className="block truncate font-mono text-[11px] text-text-dim">
          {r.reference}{currentProjectId && r.project_id === currentProjectId ? " · selected project" : ""}
        </span>
      </span>
    ) },
    { key: "generated", header: "Generated", className: "whitespace-nowrap", render: (r) => formatDateTime(r.generated_at) },
    { key: "findings", header: "Findings", align: "right", hideBelow: "sm", render: (r) => r.finding_count },
    { key: "categories", header: "Categories", hideBelow: "lg", render: (r) => {
      const mods = reportModulesFromParameters(r.parameters);
      return mods ? mods.map((m) => (MODULE_LABELS as Record<string, string>)[m] ?? m).join(", ") : "All";
    } },
    { key: "size", header: "Size", align: "right", hideBelow: "md", render: (r) => formatBytes(r.size_bytes) },
    { key: "status", header: "Status", render: (r) => {
      const badge = dl.expiredIds.has(r.id) ? "Expired" : reportBadge(r);
      return (
        <span className="block">
          <Pill tone={badge === "Expired" ? "warning" : "success"}>{badge}</Pill>
          {badge !== "Expired" && r.expires_at && <span className="mt-0.5 block text-[11px] text-text-dim">until {formatDateTime(r.expires_at)}</span>}
        </span>
      );
    } },
    { key: "actions", header: <span className="sr-only">Download</span>, align: "right", render: (r) => {
      const expired = dl.expiredIds.has(r.id) || reportBadge(r) === "Expired";
      return expired ? <span className="text-[11px] text-text-dim">File removed by retention</span> : (
        <Button size="sm" variant="ghost" disabled={dl.downloading !== null} onClick={() => dl.download(r, fallbackName(r))}
                aria-label={`Download ${r.reference}`} icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}>
          {dl.downloading === r.id ? "Downloading…" : "Download"}
        </Button>
      );
    } },
  ];
}

function ReportHistory({ projectId, projectName, version }: { projectId: string; projectName: string; version: number }) {
  const reports = useResource(`report-history:${projectId}:${version}`, (signal) => listProjectReports(projectId, { limit: 50 }, signal));
  const dl = useReportDownload();
  return (
    <Card>
      <CardHeader title="Report history" description={`Reports generated for ${projectName} (latest 50).`}
                  action={<Button size="sm" variant="ghost" onClick={reports.reload}
                                  icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}>Refresh</Button>} />
      <ResourceState state={reports.state} onRetry={reports.reload} isEmpty={(rows) => rows.length === 0}
                     empty={<EmptyState compact>No reports have been generated for this project yet.</EmptyState>}>
        {(rows) => <Table rows={sortReportsNewestFirst(rows)} rowKey={(r) => r.id} caption="Report history" columns={reportColumns(dl, () => projectName)} />}
      </ResourceState>
    </Card>
  );
}

const NO_FILTER: ReportDateFilter = { projectId: "", from: "", to: "" };

function OrganizationReports({ currentProjectId, version }: { currentProjectId: string | null; version: number }) {
  const [draft, setDraft] = useState<ReportDateFilter>(NO_FILTER);
  const [applied, setApplied] = useState<ReportDateFilter>(NO_FILTER);
  const draftError = validateReportDateFilter(draft);
  const query = organizationReportQuery(applied);
  const reports = useResource(`org-reports:${JSON.stringify(query)}:${version}`, (signal) => listOrganizationReports(query, signal));
  const dl = useReportDownload();

  return (
    <Card>
      <CardHeader title="All organisation reports" description="Every stored report in your organisation (Organisation Admin; latest 100 matching)." />
      <form className="flex flex-wrap items-end gap-3 border-b border-border px-5 py-3"
            onSubmit={(e) => { e.preventDefault(); if (!draftError) setApplied(draft); }}>
        <label className="flex flex-col gap-1 text-[11px] font-medium text-text-dim">Generated from
          <input type="date" value={draft.from} max={draft.to || undefined} onChange={(e) => setDraft({ ...draft, from: e.target.value })} className={`${controlClass} w-40`} />
        </label>
        <label className="flex flex-col gap-1 text-[11px] font-medium text-text-dim">Generated to
          <input type="date" value={draft.to} min={draft.from || undefined} onChange={(e) => setDraft({ ...draft, to: e.target.value })} className={`${controlClass} w-40`} />
        </label>
        {currentProjectId && (
          <label className="flex items-center gap-1.5 pb-1.5 text-xs text-text-main">
            <input type="checkbox" checked={draft.projectId === currentProjectId}
                   onChange={(e) => setDraft({ ...draft, projectId: e.target.checked ? currentProjectId : "" })} />
            Selected project only
          </label>
        )}
        <Button type="submit" size="sm" disabled={Boolean(draftError)}>Apply</Button>
        {(applied.from || applied.to || applied.projectId) && (
          <Button size="sm" variant="ghost" onClick={() => { setDraft(NO_FILTER); setApplied(NO_FILTER); }}>Clear</Button>
        )}
        {draftError && <p role="alert" className="w-full text-[11px] text-critical-fg">{draftError}</p>}
      </form>
      <ResourceState state={reports.state} onRetry={reports.reload} isEmpty={(rows) => rows.length === 0}
                     empty={<EmptyState compact>No reports match these filters.</EmptyState>}>
        {(rows) => <Table rows={sortReportsNewestFirst(rows)} rowKey={(r) => r.id} caption="Organisation reports"
                          columns={reportColumns(dl, (r) => r.reference, currentProjectId)} />}
      </ResourceState>
    </Card>
  );
}
