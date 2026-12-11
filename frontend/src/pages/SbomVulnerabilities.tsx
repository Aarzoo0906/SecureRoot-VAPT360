/**
 * SBOM Vulnerabilities (Phase 2A, checkpoint 2A.4): the selected project's
 * latest completed vulnerability analysis, one row per vulnerability
 * (canonical id), `#/sbom-vulnerabilities?project_id=&q=&class=&ecosystem=&severity=&source=&sort=&offset=`.
 *
 * - The analysis is project-level and runs in the background: Run analysis
 *   (admins and analysts) asks for confirmation, POSTs, and the page then
 *   polls GET .../vulnerability-analyses/latest every 5 s until it is
 *   completed or failed. Busy, duplicate and rate-limit refusals show fixed
 *   messages (utils/sbomVulnerabilities.ts), never server text.
 * - Results are read from the latest COMPLETED analysis; freshness warnings
 *   say when SBOM documents or the intelligence catalogue changed since.
 * - `project_id` in the URL selects that project (a shared link opens the
 *   same project; the server still checks access).
 * - Filters live in the URL, validated before any request; search is
 *   debounced. Severity is the source score, else a score the backend
 *   calculated from the CVSS vector (labelled "calculated").
 * - Phase 2 completion: contextual risk (level, and a score only when the
 *   context is complete), exploitation evidence (imported KEV/EPSS), the
 *   effective VEX status (analyst decisions only; the VEX filter appears only
 *   while the "sbom-vex" module is enabled) and linked findings; sort by risk.
 */
import { Bug, Play, RefreshCw, Search, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { SbomPageHeader, SbomProjectRequired } from "../components/sbom/SbomCommon";
import { AnalysisLine, FreshnessNotice, MatchClassBadge, SourceSeverity } from "../components/sbom/SbomVulnerabilityCommon";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { FormField, Input, Select } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { useModules } from "../hooks/useModules";
import { useProject } from "../hooks/useProject";
import { projectWritable } from "../utils/permissions";
import { useResource } from "../hooks/useResource";
import { ApiError } from "../services/api";
import {
  getLatestAnalysis, listSbomVulnerabilities, startVulnerabilityAnalysis, type LatestAnalysis, type VulnerabilityListItem,
  type VulnerabilityPage,
} from "../services/sbomVulnerabilities";
import {
  analysisErrorMessage, canRunAnalysis, EXPLOIT_FILTER_LABELS, EXPLOIT_FILTERS, exploitLabel, isRoutableVulnerabilityId,
  MATCH_CLASS_VIEW, MATCH_CLASSES, parseVulnerabilityQuery, RISK_LEVEL_VIEW, RISK_LEVELS, riskLabel, serialiseVulnerabilityQuery,
  SEVERITY_FILTERS, severityScoreLabel, updateFilters, VEX_FILTER_LABELS, VEX_STATE_FILTERS, vexListLabel, VULN_MAX_SEARCH_LENGTH,
  VULN_PAGE_SIZE, type VulnerabilityFilters,
} from "../utils/sbomVulnerabilities";
import { RiskBadge } from "../components/sbom/SbomRiskCommon";
import { IntelligenceSourcesPanel } from "../components/sbom/IntelligenceSourcesPanel";

interface Props {
  /** Raw hash query (without "?"); validated here. */
  query: string;
  onQueryChange: (query: string) => void;
  onOpenProjects: () => void;
  onOpenVulnerability: (vulnId: string) => void;
}

const POLL_MS = 5000;
const CLASS_OPTIONS = MATCH_CLASSES.map((c) => ({ value: c, label: MATCH_CLASS_VIEW[c].short }));
const SEVERITY_OPTIONS = SEVERITY_FILTERS.map((s) => ({ value: s, label: s === "unscored" ? "Not scored" : s[0].toUpperCase() + s.slice(1) }));
const SOURCE_OPTIONS = [{ value: "osv", label: "OSV" }, { value: "nvd", label: "NVD" }] as const;
const SORT_OPTIONS = [
  { value: "severity", label: "Severity (CVSS)" }, { value: "risk", label: "Highest contextual risk" },
  { value: "exploited", label: "Exploitation evidence" }, { value: "match", label: "Match class" },
  { value: "criticality", label: "Asset criticality" }, { value: "components", label: "Affected components" },
  { value: "id", label: "Identifier" },
] as const;
const RISK_OPTIONS = RISK_LEVELS.map((r) => ({ value: r, label: RISK_LEVEL_VIEW[r].label }));
const EXPLOIT_OPTIONS = EXPLOIT_FILTERS.map((e) => ({ value: e, label: EXPLOIT_FILTER_LABELS[e] }));
const VEX_OPTIONS = VEX_STATE_FILTERS.map((v) => ({ value: v, label: VEX_FILTER_LABELS[v] }));

export function SbomVulnerabilitiesPage({ query, onQueryChange, onOpenProjects, onOpenVulnerability }: Props) {
  const { projectId, project, select } = useProject();
  const { user } = useAuth();
  const canAnalyse = canRunAnalysis(user?.role) && projectWritable(project);   // analysis needs project write
  const vexOn = useModules().enabled.has("sbom-vex");
  const parsed = useMemo(() => parseVulnerabilityQuery(query), [query]);
  const filters = parsed.filters;

  // A link naming a project selects it once (the server still decides access).
  const linkedProject = parsed.projectId;
  const adopted = useRef<string | null>(null);
  useEffect(() => {
    if (linkedProject && linkedProject !== adopted.current) {
      adopted.current = linkedProject;
      if (linkedProject !== projectId) select(linkedProject);
    }
  }, [linkedProject, projectId, select]);

  const onQueryChangeRef = useRef(onQueryChange);
  useEffect(() => { onQueryChangeRef.current = onQueryChange; }, [onQueryChange]);
  const filtersRef = useRef(filters);
  useEffect(() => { filtersRef.current = filters; }, [filters]);
  const apply = useCallback((change: Partial<VulnerabilityFilters>) => {
    const next = updateFilters(filtersRef.current, change);
    const text = serialiseVulnerabilityQuery(next, projectId);
    if (text !== serialiseVulnerabilityQuery(filtersRef.current, projectId)) {
      filtersRef.current = next;
      onQueryChangeRef.current(text);
    }
  }, [projectId]);

  // Search: debounced; only the settled value reaches the URL.
  const [searchText, setSearchText] = useState(filters.q);
  const [seenQ, setSeenQ] = useState(filters.q);
  if (filters.q !== seenQ) {
    setSeenQ(filters.q);
    if (searchText.trim() !== filters.q) setSearchText(filters.q);
  }
  const debounced = useDebouncedValue(searchText);
  useEffect(() => {
    const next = debounced.trim();
    if (next.length <= VULN_MAX_SEARCH_LENGTH && next !== filtersRef.current.q) apply({ q: next });
  }, [debounced, apply]);

  // --- latest analysis (status, freshness), polled while one is queued or running.
  const latest = useResource(`sbom-vuln-latest:${projectId ?? ""}`, (signal) => getLatestAnalysis(projectId!, signal),
                             { enabled: projectId !== null, keepPreviousOnReload: true });
  const active = latest.data?.analysis && (latest.data.analysis.status === "queued" || latest.data.analysis.status === "running");
  const reloadLatest = latest.reload;
  useEffect(() => {
    if (!active) return;
    const timer = window.setTimeout(reloadLatest, POLL_MS);
    return () => window.clearTimeout(timer);
  }, [active, latest.data, reloadLatest]);
  const completedId = latest.data?.latest_completed?.id ?? "";

  // --- list (re-read when a newer analysis completes)
  const params = projectId ? {
    projectId, q: filters.q || null, matchClass: filters.matchClass || null, ecosystem: filters.ecosystem || null,
    severity: filters.severity || null, source: filters.source || null, risk: filters.risk || null,
    exploited: filters.exploited || null, vexState: vexOn ? filters.vex || null : null,
    sort: filters.sort, limit: VULN_PAGE_SIZE, offset: filters.offset,
  } : null;
  const list = useResource(`sbom-vulns:${JSON.stringify(params)}:${completedId}`, (signal) => listSbomVulnerabilities(params!, signal),
                           { enabled: params !== null, keepPreviousOnReload: true });
  const [lastPage, setLastPage] = useState<{ project: string | null; page: VulnerabilityPage } | null>(null);
  if (list.state.kind === "ready" && lastPage?.page !== list.state.data) setLastPage({ project: projectId, page: list.state.data });
  const loading = list.state.kind === "loading";
  const shown = list.state.kind === "ready" ? list.state.data : loading && lastPage?.project === projectId ? lastPage.page : null;
  const busy = (loading && shown !== null) || list.refreshing;

  // --- run analysis
  const [confirming, setConfirming] = useState(false);
  const [starting, setStarting] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const start = async () => {
    if (!projectId) return;
    setStarting(true);
    setRunError(null);
    try {
      await startVulnerabilityAnalysis(projectId);
      setConfirming(false);
      latest.reload();
    } catch (error) {
      setConfirming(false);
      setRunError(analysisErrorMessage(error instanceof ApiError ? (error.detail ?? error.status) : null));
    } finally {
      setStarting(false);
    }
  };

  const header = (
    <SbomPageHeader
      title="SBOM Vulnerabilities"
      description="Known vulnerabilities matched against this project's SBOM components, from imported OSV and NVD data."
      actions={projectId && (
        <>
          <Button size="sm" variant="ghost" onClick={() => { latest.reload(); list.reload(); }} disabled={loading}
                  icon={<RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canAnalyse && (
            <Button size="sm" variant="primary" disabled={Boolean(active) || starting || !latest.data?.can_analyse}
                    title={latest.data && !latest.data.can_analyse ? "Needs imported SBOM components and vulnerability intelligence" : undefined}
                    onClick={() => setConfirming(true)} icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}>
              {active ? "Analysis running…" : "Run analysis"}
            </Button>
          )}
        </>
      )}
    />
  );
  if (!projectId) return <div className="space-y-4">{header}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;

  const filtersActive = Boolean(filters.q || filters.matchClass || filters.ecosystem || filters.severity || filters.source
                                || filters.risk || filters.exploited || (vexOn && filters.vex));
  const clear = () => {
    setSearchText("");
    apply({ q: "", matchClass: "", ecosystem: "", severity: "", source: "", risk: "", exploited: "", vex: "" });
  };

  const columns: Column<VulnerabilityListItem>[] = [
    { key: "id", header: "Vulnerability", className: "max-w-md", render: (v) => (
      <div className="min-w-0">
        <p className="font-mono text-sm font-medium text-text-main">{v.canonical_id}</p>
        {v.summary && <p className="text-xs text-text-muted line-clamp-2 break-words">{v.summary}</p>}
      </div>
    ) },
    { key: "class", header: "Best match", render: (v) => <MatchClassBadge matchClass={v.best_match_class} short /> },
    { key: "risk", header: "Contextual risk", render: (v) => v.risk
      ? <RiskBadge risk={v.risk} title={`${RISK_LEVEL_VIEW[v.risk.level].description} ${riskLabel(v.risk)}`} /> : <span className="text-xs text-text-dim">—</span> },
    { key: "severity", header: "Severity", hideBelow: "sm", render: (v) => (
      <span className="inline-flex items-center gap-2" title={`CVSS: ${severityScoreLabel(v.severity_score ?? v.max_cvss_score, v.severity_origin ?? (v.max_cvss_score !== null ? "source" : null))}`}>
        <SourceSeverity band={v.severity} />
        {(v.severity_score ?? v.max_cvss_score) != null && (
          <span className="text-xs text-text-muted">
            {(v.severity_score ?? v.max_cvss_score)!.toFixed(1)}{v.severity_origin === "calculated" ? " (calc.)" : ""}
          </span>
        )}
      </span>
    ) },
    { key: "exploit", header: "Exploitation", hideBelow: "md", render: (v) => (
      <span className={`text-xs ${v.exploit?.kev ? "font-medium text-critical-fg" : "text-text-muted"}`}>{exploitLabel(v.exploit)}</span>
    ) },
    ...(vexOn ? [{ key: "vex", header: "VEX (analyst)", hideBelow: "lg" as const, render: (v: VulnerabilityListItem) => (
      <span className="text-xs text-text-muted">{vexListLabel(v.vex)}</span>
    ) }] : []),
    { key: "findings", header: "Findings", hideBelow: "lg", align: "right", render: (v) => (
      v.findings && v.findings.linked > 0
        ? <span className="text-xs" title={`${v.findings.linked} linked finding(s), ${v.findings.open} open`}>{v.findings.open} open / {v.findings.linked}</span>
        : <span className="text-xs text-text-dim">—</span>
    ) },
    { key: "components", header: "Components", align: "right", render: (v) => v.component_count },
    { key: "breakdown", header: "Confirmed / probable / insufficient", hideBelow: "lg", render: (v) => `${v.confirmed} / ${v.probable} / ${v.insufficient}` },
    { key: "sources", header: "Sources", hideBelow: "md", render: (v) => v.sources.map((s) => s.toUpperCase()).join(", ") },
  ];

  let body;
  if (shown) {
    if (!shown.analysis) {
      body = (
        <EmptyState icon={<Bug className="h-6 w-6" aria-hidden="true" />} title="No completed analysis">
          {canAnalyse ? "Run an analysis to match this project's SBOM components against imported vulnerability data."
            : "No vulnerability analysis of this project has completed yet. An analyst or admin can run one."}
        </EmptyState>
      );
    } else if (shown.total === 0) {
      body = filtersActive ? (
        <EmptyState title="No matching vulnerabilities" action={<Button size="sm" variant="primary" onClick={clear}>Clear filters</Button>}>
          No vulnerability of the latest analysis matches the current search and filters.
        </EmptyState>
      ) : <EmptyState title="No vulnerabilities matched">The latest analysis matched no imported vulnerability record to this project's components.</EmptyState>;
    } else if (shown.items.length === 0) {
      body = (
        <EmptyState title="No vulnerabilities on this page" action={<Button size="sm" variant="primary" onClick={() => apply({ offset: 0 })}>Go to the first page</Button>}>
          This page is past the end of the results.
        </EmptyState>
      );
    } else {
      body = (
        <div aria-busy={busy} className={busy ? "opacity-60 transition-opacity" : undefined}>
          <Table rows={shown.items} rowKey={(v) => v.canonical_id} columns={columns} caption="Project vulnerabilities"
                 onRowClick={(v) => { if (isRoutableVulnerabilityId(v.canonical_id)) onOpenVulnerability(v.canonical_id); }} />
          <Pagination total={shown.total} limit={shown.limit} offset={shown.offset} onOffsetChange={(offset) => apply({ offset })} noun="vulnerabilities" />
        </div>
      );
    }
  } else if (loading) {
    body = <LoadingState>Loading vulnerabilities…</LoadingState>;
  } else {
    body = <ResourceState state={list.state} onRetry={list.reload}>{() => null}</ResourceState>;
  }

  return (
    <div className="space-y-4">
      {header}
      {runError && (
        <div role="alert" className="flex items-start justify-between gap-3 rounded-lg border border-critical/40 bg-critical/10 px-4 py-2 text-xs text-critical-fg">
          {runError}
          <Button size="sm" variant="ghost" aria-label="Dismiss" onClick={() => setRunError(null)} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />} />
        </div>
      )}
      {latest.data && <Status latest={latest.data} />}
      <IntelligenceSourcesPanel />
      {shown?.summary && <SummaryCards page={shown} />}
      <Card className="overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-border px-5 py-3 md:flex-row md:flex-wrap md:items-end">
          <FormField label="Search" hint="Identifier, package name or summary; matched literally." className="md:w-72">
            {(field) => (
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-text-muted" aria-hidden="true" />
                <Input {...field} type="search" value={searchText} maxLength={VULN_MAX_SEARCH_LENGTH} placeholder="Search vulnerabilities"
                       onChange={(e) => setSearchText(e.target.value)} className="pl-8" />
              </div>
            )}
          </FormField>
          <FormField label="Match class">
            {(field) => <Select {...field} value={filters.matchClass} placeholder="All classes" options={CLASS_OPTIONS} onChange={(v) => apply({ matchClass: v })} />}
          </FormField>
          <FormField label="Severity">
            {(field) => <Select {...field} value={filters.severity} placeholder="All severities" options={SEVERITY_OPTIONS} onChange={(v) => apply({ severity: v })} />}
          </FormField>
          <FormField label="Source">
            {(field) => <Select {...field} value={filters.source} placeholder="All sources" options={[...SOURCE_OPTIONS]} onChange={(v) => apply({ source: v })} />}
          </FormField>
          <FormField label="Contextual risk">
            {(field) => <Select {...field} value={filters.risk} placeholder="All risk levels" options={RISK_OPTIONS} onChange={(v) => apply({ risk: v })} />}
          </FormField>
          <FormField label="Exploitation">
            {(field) => <Select {...field} value={filters.exploited} placeholder="Any" options={EXPLOIT_OPTIONS} onChange={(v) => apply({ exploited: v })} />}
          </FormField>
          {vexOn && (
            <FormField label="VEX status" hint="Analyst decisions only; imported statements are advisory.">
              {(field) => <Select {...field} value={filters.vex} placeholder="Any" options={VEX_OPTIONS} onChange={(v) => apply({ vex: v })} />}
            </FormField>
          )}
          <FormField label="Sort by">
            {(field) => <Select {...field} value={filters.sort} options={[...SORT_OPTIONS]} onChange={(v) => v && apply({ sort: v })} />}
          </FormField>
          <Button size="sm" variant="ghost" onClick={clear} disabled={!filtersActive && !searchText}
                  icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Clear filters</Button>
        </div>
        {body}
      </Card>
      <ConfirmDialog open={confirming} title="Run vulnerability analysis?" confirmLabel="Run analysis" busy={starting}
                     onConfirm={start} onCancel={() => setConfirming(false)}>
        Every active SBOM component of this project is matched against the imported OSV and NVD records. The analysis runs in the
        background and replaces the results shown here when it completes. It does not create or change findings; an analyst
        promotes a confirmed match to Finding Management explicitly from the vulnerability's detail page.
      </ConfirmDialog>
    </div>
  );
}

function Status({ latest }: { latest: LatestAnalysis }) {
  const a = latest.analysis;
  return (
    <div className="space-y-2">
      {a && (a.status === "queued" || a.status === "running") && (
        <div role="status" className="rounded-lg border border-border bg-surface-raised/60 px-4 py-2 text-xs text-text-muted">
          An analysis is {a.status}. This page updates when it finishes.
        </div>
      )}
      {a?.status === "failed" && (
        <div role="status" className="rounded-lg border border-critical/40 bg-critical/10 px-4 py-2 text-xs text-critical-fg">
          The latest analysis failed: {analysisErrorMessage(a.error_code)} {latest.latest_completed ? "Results below are from the last completed analysis." : ""}
        </div>
      )}
      {latest.catalogue_records === 0 && (
        <div role="status" className="rounded-lg border border-border bg-surface-raised/60 px-4 py-2 text-xs text-text-muted">
          {analysisErrorMessage("catalogue_empty")}
        </div>
      )}
      <FreshnessNotice freshness={latest.freshness} />
      {latest.latest_completed && <AnalysisLine analysis={latest.latest_completed} />}
    </div>
  );
}

function SummaryCards({ page }: { page: VulnerabilityPage }) {
  const s = page.summary!;
  const cards = [
    { label: "Vulnerabilities", value: s.vulnerabilities, hint: "Distinct identifiers matched" },
    { label: "With a confirmed match", value: s.with_confirmed, hint: "Version inside an OSV affected range" },
    { label: "Probable only", value: s.probable_only, hint: "Needs review; not confirmed" },
    { label: "Insufficient information only", value: s.insufficient_only, hint: "Could not be evaluated reliably" },
    { label: "Affected components", value: s.affected_components, hint: "Component versions with any match" },
  ];
  const r = s.risk;
  if (r) {
    cards.push(
      { label: "Critical / high risk", value: (r.by_level.critical ?? 0) + (r.by_level.high ?? 0), hint: "Contextual risk of the riskiest component" },
      { label: "Known exploited", value: r.kev, hint: r.kev_data_available ? "In the imported CISA KEV catalogue" : "No KEV data imported" },
      { label: "Undetermined risk", value: r.by_level.undetermined ?? 0, hint: "No CVSS score from any source" },
      { label: "Linked to findings", value: r.linked_to_findings, hint: "Promoted or linked to Finding Management" },
      { label: "Stale VEX decisions", value: r.with_stale_decisions, hint: "Evidence changed since the analyst decided" },
    );
  }
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
      {cards.map((c) => (
        <Card key={c.label} className="p-4">
          <p className="text-[11px] font-medium uppercase tracking-wide text-text-dim">{c.label}</p>
          <p className="mt-1 text-2xl font-semibold text-text-main">{c.value}</p>
          <p className="text-[11px] text-text-muted">{c.hint}</p>
        </Card>
      ))}
    </div>
  );
}
