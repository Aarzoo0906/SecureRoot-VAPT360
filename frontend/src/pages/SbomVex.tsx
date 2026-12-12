/**
 * VEX (Phase 2B): the selected project's VEX documents, statements and the
 * analyst review of every (vulnerability, component) pair,
 * `#/sbom-vex?project_id=&tab=overview|documents|statements|review&q=&status=&source=&review=&correlation=&document=&offset=`.
 *
 * - Shown only while the backend reports the "sbom-vex" module (it needs the
 *   SBOM and vulnerability modules too).
 * - Upload (admins and analysts): a JSON CycloneDX VEX or OpenVEX file is sent
 *   as-is; rejected documents are recorded and their errors shown; nothing
 *   from them is applied. Provenance is always shown as unverified.
 * - Statements apply only to components with the exact same package URL or
 *   CPE in this project; ambiguous or unresolved ones are listed, not applied.
 * - Review: VEX never changes the automated match. Imported statements are
 *   advisory ("Awaiting analyst review"); only an analyst decision (accepting
 *   or rejecting a statement, or the analyst's own status) is effective.
 *   Conflicts, stale and reopened decisions are flagged. "Affected" is never
 *   presented as exploitability.
 */
import { FileJson, RefreshCw, Search, ShieldCheck, Upload, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type ReactNode } from "react";
import { SbomPageHeader, SbomProjectRequired } from "../components/sbom/SbomCommon";
import { SbomVexDocumentDetail } from "../components/sbom/SbomVexDocumentDetail";
import { SbomVexReviewPanel } from "../components/sbom/SbomVexReviewPanel";
import {
  CorrelationBadge, LifecycleBadge, ProvenanceNote, ReviewReasons, ReviewStateBadge, SourceBadge, StaleCorrelationNotice, VexStatusBadge,
} from "../components/sbom/SbomVexCommon";
import { MatchClassBadge } from "../components/sbom/SbomVulnerabilityCommon";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input, Select } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { useProject } from "../hooks/useProject";
import { projectWritable } from "../utils/permissions";
import { useResource, type LoadState } from "../hooks/useResource";
import { ApiError } from "../services/api";
import {
  getReconciliation, getVexDocument, getVexOverview, listVexDocuments, listVexStatements, uploadVexDocument, type VexDocument, type VexPair,
  type VexStatement,
} from "../services/sbomVex";
import {
  canWriteVex, componentLabel, CORRELATION_STATUSES, vexWhen as when, CORRELATION_VIEW, describeFailedImport, describeVexUploadError,
  EFFECTIVE_SOURCE_LABELS, EFFECTIVE_SOURCES, isPendingImport, vexErrorMessage,
  justificationLabel, parseVexQuery, reasonText, REVIEW_STATE_VIEW, REVIEW_STATES, serialiseVexQuery, STATUS_VIEW, updateVexFilters, VEX_MAX_SEARCH_LENGTH,
  VEX_MAX_UPLOAD_BYTES, VEX_PAGE_SIZE, VEX_STATUSES, VEX_TABS, type VexFilters, type VexTab, type VexUploadFailure,
} from "../utils/sbomVex";

// Phase 2 completion: asynchronous import polling (2 s, at most ~5 minutes before handing over to the document list).
const VEX_POLL_MS = 2000;
const VEX_POLL_ATTEMPTS = 150;

interface Props {
  /** Raw hash query (without "?"); validated here. */
  query: string;
  onQueryChange: (query: string) => void;
  onOpenProjects: () => void;
  onOpenVulnerability: (vulnId: string) => void;
}

const TAB_LABELS: Record<VexTab, string> = { overview: "Overview", documents: "Documents", statements: "Statements", review: "Review" };
const STATUS_OPTIONS = VEX_STATUSES.map((s) => ({ value: s, label: STATUS_VIEW[s].label }));
const SOURCE_OPTIONS = EFFECTIVE_SOURCES.map((s) => ({ value: s, label: EFFECTIVE_SOURCE_LABELS[s] }));
const CORRELATION_OPTIONS = CORRELATION_STATUSES.map((s) => ({ value: s, label: CORRELATION_VIEW[s].label }));
const REVIEW_STATE_OPTIONS = REVIEW_STATES.map((s) => ({ value: s, label: REVIEW_STATE_VIEW[s].label }));

export function SbomVexPage({ query, onQueryChange, onOpenProjects, onOpenVulnerability }: Props) {
  const { projectId, project, select } = useProject();
  const { user } = useAuth();
  const canWrite = canWriteVex(user?.role) && projectWritable(project);
  const parsed = useMemo(() => parseVexQuery(query), [query]);
  const filters = parsed.filters;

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
  const apply = useCallback((change: Partial<VexFilters>) => {
    const next = updateVexFilters(filtersRef.current, change);
    const text = serialiseVexQuery(next, projectId);
    if (text !== serialiseVexQuery(filtersRef.current, projectId)) {
      filtersRef.current = next;
      onQueryChangeRef.current(text);
    }
  }, [projectId]);

  const [searchText, setSearchText] = useState(filters.q);
  const [seenQ, setSeenQ] = useState(filters.q);
  if (filters.q !== seenQ) {
    setSeenQ(filters.q);
    if (searchText.trim() !== filters.q) setSearchText(filters.q);
  }
  const debounced = useDebouncedValue(searchText);
  useEffect(() => {
    const next = debounced.trim();
    if (next.length <= VEX_MAX_SEARCH_LENGTH && next !== filtersRef.current.q) apply({ q: next });
  }, [debounced, apply]);

  const [version, setVersion] = useState(0);                 // bumped after any change, so every tab re-reads
  const changed = useCallback(() => setVersion((v) => v + 1), []);
  const [uploading, setUploading] = useState(false);

  const header = (
    <SbomPageHeader
      title="VEX"
      description="Vulnerability Exploitability eXchange statements for this project's SBOM components, with analyst review."
      actions={projectId && (
        <>
          <Button size="sm" variant="ghost" onClick={changed} icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}>Refresh</Button>
          {canWrite && (
            <Button size="sm" variant="primary" onClick={() => setUploading(true)} icon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}>
              Upload VEX
            </Button>
          )}
        </>
      )}
    />
  );
  if (!projectId) return <div className="space-y-4">{header}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;

  return (
    <div className="space-y-4">
      {header}
      <nav aria-label="VEX sections" className="flex flex-wrap gap-1 border-b border-border">
        {VEX_TABS.map((t) => (
          <button key={t} type="button" role="tab" aria-selected={filters.tab === t} onClick={() => { setSearchText(""); apply({ tab: t }); }}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm ${filters.tab === t ? "border-primary text-text-main" : "border-transparent text-text-muted hover:text-text-main"}`}>
            {TAB_LABELS[t]}
          </button>
        ))}
      </nav>
      {filters.tab === "overview" && <OverviewTab projectId={projectId} version={version} apply={apply} />}
      {filters.tab === "documents" && <DocumentsTab projectId={projectId} version={version} filters={filters} apply={apply}
                                                     searchText={searchText} setSearchText={setSearchText} />}
      {filters.tab === "statements" && <StatementsTab projectId={projectId} version={version} filters={filters} apply={apply}
                                                       searchText={searchText} setSearchText={setSearchText} />}
      {filters.tab === "review" && <ReviewTab projectId={projectId} version={version} filters={filters} apply={apply} canWrite={canWrite}
                                              searchText={searchText} setSearchText={setSearchText} changed={changed}
                                              onOpenVulnerability={onOpenVulnerability} />}
      <SbomVexDocumentDetail projectId={projectId} documentId={filters.document || null} canWrite={canWrite}
                             onClose={() => apply({ document: "", offset: filters.offset })} onChanged={changed}
                             onOpenDocument={(id) => apply({ document: id, offset: filters.offset })} />
      <UploadDrawer open={uploading} projectId={projectId} onClose={() => setUploading(false)}
                    onUploaded={(id) => { setUploading(false); changed(); apply({ tab: "documents", document: id }); }}
                    onOpenDocument={(id) => { setUploading(false); apply({ tab: "documents", document: id }); }} />
    </div>
  );
}

// ---------------------------------------------------------------- overview

function OverviewTab({ projectId, version, apply }: { projectId: string; version: number; apply: (c: Partial<VexFilters>) => void }) {
  const overview = useResource(`vex-overview:${projectId}:${version}`, (signal) => getVexOverview(projectId, signal), { keepPreviousOnReload: true });
  return (
    <ResourceState state={overview.state} onRetry={overview.reload}>
      {(o) => {
        const docs = Object.values(o.documents).reduce((a, b) => a + b, 0);
        const cards = [
          { label: "Active documents", value: o.documents.active ?? 0, hint: `${docs} imported or rejected in total`, go: { tab: "documents" as const } },
          { label: "Awaiting analyst review", value: o.awaiting_review, hint: "Imported statements are advisory until reviewed",
            go: { tab: "review" as const, reviewState: "awaiting_review" as const } },
          { label: "Needs review", value: o.review_required, hint: "Unreviewed statements, conflicts, stale or reopened decisions", go: { tab: "review" as const, review: "required" as const } },
          { label: "Conflicts", value: o.conflicts, hint: "Publishers disagree about a component", go: { tab: "review" as const, review: "required" as const } },
          { label: "Undecided matches", value: o.unreviewed_matches, hint: "Automated matches with no VEX or decision", go: { tab: "review" as const, source: "none" as const } },
          { label: "Unresolved statements", value: (o.correlation.unresolved ?? 0) + (o.correlation.ambiguous ?? 0), hint: "Not applied to any component",
            go: { tab: "statements" as const, correlation: "unresolved" as const } },
        ];
        return (
          <div className="space-y-4">
            <StaleCorrelationNotice stale={o.correlation_stale} />
            <ProvenanceNote />
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
              {cards.map((c) => (
                <button key={c.label} type="button" onClick={() => apply(c.go)} className="text-left">
                  <Card className="h-full p-4 transition-colors hover:border-primary/60">
                    <p className="text-[11px] font-medium uppercase tracking-wide text-text-dim">{c.label}</p>
                    <p className="mt-1 text-2xl font-semibold text-text-main">{c.value}</p>
                    <p className="text-[11px] text-text-muted">{c.hint}</p>
                  </Card>
                </button>
              ))}
            </div>
            <div className="grid gap-3 lg:grid-cols-2">
              <Card className="p-4">
                <h3 className="text-sm font-semibold text-text-main">Components by effective status (analyst decisions)</h3>
                <ul className="mt-2 space-y-1 text-xs">
                  {VEX_STATUSES.map((s) => (
                    <li key={s} className="flex items-center justify-between gap-2">
                      <VexStatusBadge status={s} /><span className="text-text-main">{o.components_by_status[s] ?? 0}</span>
                    </li>
                  ))}
                </ul>
                <p className="mt-2 text-[11px] text-text-muted">{STATUS_VIEW.affected.description}</p>
              </Card>
              <Card className="p-4">
                <h3 className="text-sm font-semibold text-text-main">Recent documents</h3>
                {o.recent_documents.length === 0 ? <p className="mt-2 text-xs text-text-muted">No VEX document has been uploaded to this project yet.</p> : (
                  <ul className="mt-2 divide-y divide-border text-xs">
                    {o.recent_documents.map((d) => (
                      <li key={d.id}>
                        <button type="button" className="flex w-full items-center justify-between gap-2 py-1.5 text-left hover:text-primary"
                                onClick={() => apply({ tab: "documents", document: d.id })}>
                          <span className="min-w-0 truncate text-text-main">{d.file_name}</span>
                          <span className="shrink-0 text-text-muted">{d.import_status === "failed" ? "Rejected"
                            : isPendingImport(d.import_status) ? "Importing…" : <LifecycleBadge lifecycle={d.lifecycle_status} />}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            </div>
            {!o.analysis_completed_at && (
              <p className="text-xs text-text-muted">No vulnerability analysis has completed for this project; VEX statements are listed without automated matches.</p>
            )}
          </div>
        );
      }}
    </ResourceState>
  );
}

// ---------------------------------------------------------------- shared list chrome

interface ListProps {
  projectId: string;
  version: number;
  filters: VexFilters;
  apply: (c: Partial<VexFilters>) => void;
  searchText: string;
  setSearchText: (v: string) => void;
}

function SearchField({ searchText, setSearchText, label, hint }: { searchText: string; setSearchText: (v: string) => void; label: string; hint: string }) {
  return (
    <FormField label="Search" hint={hint} className="md:w-72">
      {(field) => (
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-text-muted" aria-hidden="true" />
          <Input {...field} type="search" value={searchText} maxLength={VEX_MAX_SEARCH_LENGTH} placeholder={label}
                 onChange={(e) => setSearchText(e.target.value)} className="pl-8" />
        </div>
      )}
    </FormField>
  );
}

function ListBody<T>({ state, reload, total, empty, filtered, clear, children }: {
  state: LoadState<T>; reload: () => void; total: number | null; empty: string; filtered: boolean; clear: () => void;
  children: (data: T) => ReactNode;
}) {
  if (state.kind === "loading") return <LoadingState>Loading…</LoadingState>;
  if (state.kind !== "ready") return <ResourceState state={state} onRetry={reload}>{() => null}</ResourceState>;
  if (total === 0) {
    return filtered ? (
      <EmptyState title="Nothing matches" action={<Button size="sm" variant="primary" onClick={clear}>Clear filters</Button>}>
        Nothing matches the current search and filters.
      </EmptyState>
    ) : <EmptyState icon={<FileJson className="h-6 w-6" aria-hidden="true" />} title={empty} />;
  }
  return <>{children(state.data)}</>;
}

// ---------------------------------------------------------------- documents

function DocumentsTab({ projectId, version, filters, apply, searchText, setSearchText }: ListProps) {
  const params = { projectId, q: filters.q || null, limit: VEX_PAGE_SIZE, offset: filters.offset };
  const list = useResource(`vex-docs:${JSON.stringify(params)}:${version}`, (signal) => listVexDocuments(params, signal), { keepPreviousOnReload: true });
  const columns: Column<VexDocument>[] = [
    { key: "file", header: "Document", className: "max-w-sm", render: (d) => (
      <div className="min-w-0">
        <p className="truncate text-sm font-medium text-text-main">{d.file_name}</p>
        <p className="truncate text-xs text-text-muted">{d.author ?? d.publisher ?? "No author stated"}</p>
      </div>
    ) },
    { key: "format", header: "Format", hideBelow: "sm", render: (d) => d.format ? `${d.format === "openvex" ? "OpenVEX" : "CycloneDX"} ${d.spec_version ?? ""}` : "—" },
    { key: "status", header: "Status", render: (d) => d.import_status === "failed"
      ? <span className="text-xs text-critical-fg">Rejected</span>
      : isPendingImport(d.import_status) ? <span className="text-xs text-text-muted">{d.stalled ? "Stalled (will be marked failed)" : d.import_status === "queued" ? "Queued" : "Processing"}</span>
      : <LifecycleBadge lifecycle={d.lifecycle_status} /> },
    { key: "statements", header: "Statements", align: "right", hideBelow: "md", render: (d) => d.statement_count },
    { key: "imported", header: "Uploaded", hideBelow: "lg", render: (d) => when(d.created_at) },
  ];
  const clear = () => { setSearchText(""); apply({ q: "" }); };
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-border px-5 py-3 md:flex-row md:items-end">
        <SearchField searchText={searchText} setSearchText={setSearchText} label="Search documents" hint="File name, author, publisher or document id." />
      </div>
      <ListBody state={list.state} reload={list.reload} total={list.data?.total ?? null} empty="No VEX documents yet" filtered={Boolean(filters.q)} clear={clear}>
        {(page) => (
          <>
            <Table rows={page.items} rowKey={(d) => d.id} columns={columns} caption="VEX documents" onRowClick={(d) => apply({ document: d.id, offset: filters.offset })} />
            <Pagination total={page.total} limit={page.limit} offset={page.offset} onOffsetChange={(offset) => apply({ offset })} noun="documents" />
          </>
        )}
      </ListBody>
    </Card>
  );
}

// ---------------------------------------------------------------- statements

function StatementsTab({ projectId, version, filters, apply, searchText, setSearchText }: ListProps) {
  const params = { projectId, q: filters.q || null, status: filters.status || null, correlation: filters.correlation || null,
                   limit: VEX_PAGE_SIZE, offset: filters.offset };
  const list = useResource(`vex-statements:${JSON.stringify(params)}:${version}`, (signal) => listVexStatements(params, signal), { keepPreviousOnReload: true });
  const columns: Column<VexStatement>[] = [
    { key: "vuln", header: "Vulnerability", render: (s) => (
      <div className="min-w-0">
        <p className="font-mono text-sm text-text-main">{s.canonical_id}</p>
        {s.canonical_id !== s.vulnerability_id && <p className="font-mono text-[11px] text-text-dim">stated as {s.vulnerability_id}</p>}
      </div>
    ) },
    { key: "product", header: "Product", className: "max-w-xs", render: (s) => (
      <div className="min-w-0">
        <p className="truncate font-mono text-xs text-text-main" title={s.product_ref}>{s.product_ref}</p>
        {s.correlation_reason && <p className="text-[11px] text-warning-fg">{reasonText(s.correlation_reason)}</p>}
      </div>
    ) },
    { key: "status", header: "Status", render: (s) => <VexStatusBadge status={s.status} /> },
    { key: "justification", header: "Justification", hideBelow: "lg", render: (s) => <span className="text-xs">{justificationLabel(s.justification)}</span> },
    { key: "correlation", header: "Applied", hideBelow: "md", render: (s) => <CorrelationBadge status={s.correlation_status} /> },
    { key: "doc", header: "Document", hideBelow: "xl", render: (s) => <span className="text-xs text-text-muted">{s.document_author ?? "—"} · {s.document_lifecycle}</span> },
  ];
  const filtered = Boolean(filters.q || filters.status || filters.correlation);
  const clear = () => { setSearchText(""); apply({ q: "", status: "", correlation: "" }); };
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-border px-5 py-3 md:flex-row md:flex-wrap md:items-end">
        <SearchField searchText={searchText} setSearchText={setSearchText} label="Search statements" hint="Vulnerability id or product identifier." />
        <FormField label="Status">
          {(field) => <Select {...field} value={filters.status} placeholder="All statuses" options={STATUS_OPTIONS} onChange={(v) => apply({ status: v })} />}
        </FormField>
        <FormField label="Applied">
          {(field) => <Select {...field} value={filters.correlation} placeholder="All" options={CORRELATION_OPTIONS} onChange={(v) => apply({ correlation: v })} />}
        </FormField>
        <Button size="sm" variant="ghost" onClick={clear} disabled={!filtered && !searchText} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Clear filters</Button>
      </div>
      <ListBody state={list.state} reload={list.reload} total={list.data?.total ?? null} empty="No VEX statements yet" filtered={filtered} clear={clear}>
        {(page) => (
          <>
            <Table rows={page.items} rowKey={(s) => s.id} columns={columns} caption="VEX statements"
                   onRowClick={(s) => apply({ document: s.document_id, offset: filters.offset })} />
            <Pagination total={page.total} limit={page.limit} offset={page.offset} onOffsetChange={(offset) => apply({ offset })} noun="statements" />
          </>
        )}
      </ListBody>
    </Card>
  );
}

// ---------------------------------------------------------------- review (reconciliation)

function ReviewTab({ projectId, version, filters, apply, searchText, setSearchText, canWrite, changed, onOpenVulnerability }: ListProps & {
  canWrite: boolean; changed: () => void; onOpenVulnerability: (id: string) => void;
}) {
  const params = { projectId, q: filters.q || null, status: filters.status || null, source: filters.source || null,
                   reviewRequired: filters.review === "required" ? true : null, reviewState: filters.reviewState || null,
                   limit: VEX_PAGE_SIZE, offset: filters.offset };
  const list = useResource(`vex-review:${JSON.stringify(params)}:${version}`, (signal) => getReconciliation(params, signal), { keepPreviousOnReload: true });
  const [selected, setSelected] = useState<string | null>(null);
  const pairKey = (p: VexPair) => `${p.canonical_id}|${p.identity_key}`;
  const [lastPair, setLastPair] = useState<VexPair | null>(null);
  const current = selected ? list.data?.items.find((p) => pairKey(p) === selected) ?? null : null;
  if (current && current !== lastPair) setLastPair(current);
  const shownPair = selected ? current ?? (lastPair && pairKey(lastPair) === selected ? lastPair : null) : null;

  const columns: Column<VexPair>[] = [
    { key: "vuln", header: "Vulnerability", render: (p) => (
      <button type="button" className="font-mono text-sm text-text-main hover:text-primary"
              onClick={(e) => { e.stopPropagation(); onOpenVulnerability(p.canonical_id); }}>{p.canonical_id}</button>
    ) },
    { key: "component", header: "Component", className: "max-w-xs", render: (p) => <span className="truncate text-xs text-text-main">{componentLabel(p.component, p.identity_key)}</span> },
    { key: "match", header: "Automated match", hideBelow: "md", render: (p) => p.match_class ? <MatchClassBadge matchClass={p.match_class} short /> : <span className="text-xs text-text-muted">None</span> },
    { key: "vex", header: "Stated (advisory)", render: (p) => p.conflict ? <span className="text-xs text-warning-fg">Conflict</span> : <VexStatusBadge status={p.vex_status} /> },
    { key: "state", header: "Review state", render: (p) => <ReviewStateBadge state={p.review_state} /> },
    { key: "effective", header: "Effective", render: (p) => (
      <span className="flex flex-col items-start gap-1"><VexStatusBadge status={p.effective_status} /><SourceBadge source={p.effective_source} /></span>
    ) },
    { key: "review", header: "Review", hideBelow: "lg", render: (p) => p.review_required ? <ReviewReasons reasons={p.review_reasons.slice(0, 2)} /> : <span className="text-xs text-text-muted">—</span> },
  ];
  const filtered = Boolean(filters.q || filters.status || filters.source || filters.review || filters.reviewState);
  const clear = () => { setSearchText(""); apply({ q: "", status: "", source: "", review: "", reviewState: "" }); };
  return (
    <>
      {list.data?.counts && (
        <p className="text-xs text-text-muted" data-testid="vex-review-counts">
          {list.data.counts.pairs} pairs · {list.data.counts.review_required} need review · {list.data.counts.conflicts} conflicts · {list.data.counts.decided} decided by an analyst
          {list.data.analysis_completed_at ? ` · automated matches from the analysis completed ${when(list.data.analysis_completed_at)}` : " · no completed vulnerability analysis"}
        </p>
      )}
      <Card className="overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-border px-5 py-3 md:flex-row md:flex-wrap md:items-end">
          <SearchField searchText={searchText} setSearchText={setSearchText} label="Search vulnerabilities" hint="Vulnerability identifier." />
          <FormField label="Effective status">
            {(field) => <Select {...field} value={filters.status} placeholder="All" options={STATUS_OPTIONS} onChange={(v) => apply({ status: v })} />}
          </FormField>
          <FormField label="Review state">
            {(field) => <Select {...field} value={filters.reviewState} placeholder="All" options={REVIEW_STATE_OPTIONS} onChange={(v) => apply({ reviewState: v })} />}
          </FormField>
          <FormField label="Decided by">
            {(field) => <Select {...field} value={filters.source} placeholder="All" options={SOURCE_OPTIONS} onChange={(v) => apply({ source: v })} />}
          </FormField>
          <label className="flex items-center gap-2 pb-2 text-xs text-text-muted">
            <input type="checkbox" checked={filters.review === "required"} onChange={(e: ChangeEvent<HTMLInputElement>) => apply({ review: e.target.checked ? "required" : "" })} />
            Needs review only
          </label>
          <Button size="sm" variant="ghost" onClick={clear} disabled={!filtered && !searchText} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Clear filters</Button>
        </div>
        <ListBody state={list.state} reload={list.reload} total={list.data?.total ?? null} empty="Nothing to review: no automated matches or applicable VEX statements"
                  filtered={filtered} clear={clear}>
          {(page) => (
            <>
              <Table rows={page.items} rowKey={pairKey} columns={columns} caption="Vulnerability and component review" onRowClick={(p) => setSelected(pairKey(p))} />
              <Pagination total={page.total} limit={page.limit} offset={page.offset} onOffsetChange={(offset) => apply({ offset })} noun="pairs" />
            </>
          )}
        </ListBody>
      </Card>
      <SbomVexReviewPanel projectId={projectId} pair={shownPair} canWrite={canWrite} onClose={() => setSelected(null)}
                          onChanged={() => { changed(); list.reload(); }} />
    </>
  );
}

// ---------------------------------------------------------------- upload

function UploadDrawer({ open, projectId, onClose, onUploaded, onOpenDocument }: {
  open: boolean; projectId: string; onClose: () => void; onUploaded: (id: string) => void; onOpenDocument: (id: string) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [failure, setFailure] = useState<VexUploadFailure | null>(null);
  const tooLarge = file !== null && file.size > VEX_MAX_UPLOAD_BYTES;
  const reset = () => { setFile(null); setFailure(null); setProgress(null); };
  // Phase 2 completion (F): the upload answers 202 with a QUEUED document; poll it until completed or failed.
  const waitForImport = async (docId: string) => {
    for (let attempt = 0; attempt < VEX_POLL_ATTEMPTS; attempt++) {
      const doc = await getVexDocument(docId, projectId);
      if (doc.import_status === "completed") return doc;
      if (doc.import_status === "failed" || doc.stalled) return doc;
      setProgress(doc.import_status === "queued" ? "Queued for import…" : "Validating, storing and correlating statements…");
      await new Promise((resolve) => window.setTimeout(resolve, VEX_POLL_MS));
    }
    return null;
  };
  const send = async (reimport = false) => {
    if (!file || tooLarge || file.size === 0) return;
    setBusy(true);
    setFailure(null);
    setProgress("Uploading…");
    try {
      const queued = await uploadVexDocument(projectId, file, file.name, undefined, reimport);
      const doc = await waitForImport(queued.id);
      if (doc === null) {
        setFailure({ kind: "other", message: "The import is still running. It will appear in the document list when it finishes." });
        onUploaded(queued.id);
      } else if (doc.import_status === "completed") {
        reset();
        onUploaded(doc.id);
      } else {
        setFailure(doc.stalled ? { kind: "other", message: vexErrorMessage("abandoned") } : describeFailedImport(doc));
      }
    } catch (error) {
      setFailure(describeVexUploadError(error instanceof ApiError ? { status: error.status, raw: error.raw } : null));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };
  return (
    <Drawer open={open} onClose={() => { if (!busy) { reset(); onClose(); } }} closeDisabled={busy} title="Upload a VEX document"
            description="JSON CycloneDX VEX (1.4 to 1.6) or OpenVEX 0.2.0, at most 5 MiB."
            footer={<div className="flex justify-end gap-2">
              <Button size="sm" variant="ghost" onClick={() => { reset(); onClose(); }} disabled={busy}>Cancel</Button>
              <Button size="sm" variant="primary" onClick={() => send(false)} disabled={!file || tooLarge || busy} icon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}>
                {busy ? "Importing…" : "Upload and validate"}
              </Button>
            </div>}>
      <div className="space-y-4 text-sm">
        <FormField label="VEX file" error={tooLarge ? "The file is larger than 5 MiB." : undefined}>
          {(field) => <Input {...field} type="file" accept=".json,application/json"
                             onChange={(e) => { setFailure(null); setFile(e.target.files?.[0] ?? null); }} />}
        </FormField>
        <ul className="list-inside list-disc space-y-1 text-xs text-text-muted">
          <li>Statements apply only to components with the exact same package URL or CPE in this project. Names are never matched.</li>
          <li>Links inside the document are never fetched. Signatures are not verified: provenance is recorded as unverified.</li>
          <li>A rejected document is kept with its errors; nothing from it is applied.</li>
          <li>The import runs in the background; this window shows its progress. Imported statements are advisory until an analyst reviews them.</li>
        </ul>
        {progress && <p role="status" aria-live="polite" className="text-xs text-text-muted">{progress}</p>}
        {failure && (
          <div role="alert" className="space-y-2 rounded-lg border border-critical/40 bg-critical/10 px-4 py-3 text-xs text-critical-fg">
            <p>{failure.message}</p>
            {failure.kind === "rejected" && failure.errors.length > 0 && (
              <ul className="space-y-0.5">{failure.errors.map((e, i) => <li key={i} className="break-words">{e.code}{e.path ? ` at ${e.path}` : ""}{e.message ? `: ${e.message}` : ""}</li>)}</ul>
            )}
            {failure.kind === "duplicate" && failure.existingDocumentId && (
              <Button size="sm" variant="secondary" onClick={() => onOpenDocument(failure.existingDocumentId!)}>Open the existing document</Button>
            )}
            {failure.kind === "withdrawn" && (
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="primary" disabled={busy} onClick={() => send(true)}>Re-import as a new document</Button>
                {failure.existingDocumentId && (
                  <Button size="sm" variant="secondary" onClick={() => onOpenDocument(failure.existingDocumentId!)}>Open the withdrawn document</Button>
                )}
              </div>
            )}
            {failure.kind === "rejected" && failure.documentId && (
              <Button size="sm" variant="secondary" onClick={() => onOpenDocument(failure.documentId!)}>Open the rejected document</Button>
            )}
          </div>
        )}
      </div>
    </Drawer>
  );
}
