import { ChevronDown, ChevronRight, RefreshCw, Search, X } from "lucide-react";
import { useId, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { FilterSelect, FormField, Input, Select, Textarea, controlClass } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { AttackPathChart } from "../components/findings/AttackPathChart";
import { ProjectAttackMap } from "../components/findings/ProjectAttackMap";
import { EvidencePanel } from "../components/findings/EvidencePanel";
import { FindingComments } from "../components/findings/FindingComments";
import { SbomFindingEvidence } from "../components/findings/SbomFindingEvidence";
import { AiFindingAssist, AiSummaryPanel } from "../components/ai/AiPanels";
import { useModules } from "../hooks/useModules";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { errorMessage, useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { can } from "../utils/permissions";
import {
  FINDING_MODULES,
  SEVERITIES,
  STATUSES,
  bulkUpdateStatus,
  getFinding,
  getHistory,
  listFindings,
  listOccurrences,
  updateStatus,
  type ApiFindingStatus,
  type BulkStatusResult,
  type FindingDetail,
  type FindingOccurrence,
  type FindingStatusChange,
  type FindingSummaryItem,
  type Page,
  type SortField,
} from "../services/findings";
import { FINDING_SCANNERS, formatDateTime, scannerLabel, severityLabel, shortId, statusLabel } from "../utils/findings";
import { NONE_RECORDED, NOT_PROVIDED, cvssText, factText, isStaleConflict, reasonProblem, transitionOptions } from "../utils/findingReview";
import { localDateString, riskAcceptanceUntil } from "../utils/riskAcceptance";
import {
  DEFAULT_FINDING_FILTERS, MAX_SEARCH_LENGTH, checkCwe, findingListParams, hasActiveFilters, parseFindingFilters, serialiseFindingFilters,
  type FindingFilters,
} from "../utils/findingFilters";
import { groupByCwe, toggleCollapsed } from "../utils/findingGroups";
import {
  MAX_BULK_FINDINGS, MAX_BULK_REASON_LENGTH, SELECTION_CAP_MESSAGE, blockedTransitions, buildBulkRequest, bulkReasonRequired,
  pageSelectionState, selectionAfterResult, setPageSelection, summariseBulkResult, toggleSelection, type BulkSummary,
  type PageSelectionState, type SelectionChange,
} from "../utils/bulkTriage";

const PAGE_SIZE = 25;
const inputClass = controlClass;
const NO_IDS: readonly string[] = [];

/** Category filter labels (the backend's ScanModule values). */
const MODULE_LABELS: Record<(typeof FINDING_MODULES)[number], string> = { web: "Web", api: "API", mobile: "Mobile", network: "Network" };

interface FindingsPageProps {
  /** Finding to show in the detail panel; comes from `#/vulnerabilities/<id>`. */
  initialFindingId?: string | null;
  /** Called when the user opens or closes the detail panel; the shell mirrors it into the hash. */
  onSelect?: (id: string | null) => void;
  /** Raw filter query from `#/vulnerabilities?…` (utils/findingFilters.ts validates it). */
  query?: string;
  /** Called with the new filter query; the shell mirrors it into the hash. Local state when omitted. */
  onQueryChange?: (query: string) => void;
}

type ColumnKey = SortField | "asset" | "scanner" | "cwe" | "select";

const COLUMNS: Column<FindingSummaryItem, ColumnKey>[] = [
  { key: "title", header: "Finding", sortable: true, className: "max-w-md",
    render: (row) => (
      <>
        <p className="truncate font-medium text-text-main">{row.title}</p>
        <p className="truncate font-mono text-[11px] text-text-dim">{row.location ?? "—"}</p>
      </>
    ) },
  { key: "asset", header: "Asset", className: "font-mono text-text-muted", hideBelow: "sm", render: (row) => row.asset.target },
  { key: "severity", header: "Severity", sortable: true, render: (row) => <SeverityBadge severity={severityLabel[row.severity]} /> },
  { key: "status", header: "Status", sortable: true, render: (row) => <StatusBadge status={statusLabel[row.status]} /> },
  { key: "cwe", header: "CWE", className: "whitespace-nowrap font-mono text-text-muted", hideBelow: "lg", render: (row) => row.cwe_id ?? "—" },
  { key: "scanner", header: "Scanner", className: "text-text-muted", hideBelow: "md", render: (row) => scannerLabel[row.scanner] ?? row.scanner },
  { key: "first_seen_at", header: "First seen", sortable: true, className: "whitespace-nowrap text-text-muted", hideBelow: "xl",
    render: (row) => formatDateTime(row.first_seen_at) },
  { key: "last_seen_at", header: "Last seen", sortable: true, className: "whitespace-nowrap text-text-muted", hideBelow: "lg",
    render: (row) => formatDateTime(row.last_seen_at) },
  { key: "occurrence_count", header: "Seen", sortable: true, align: "right", className: "text-text-muted", hideBelow: "md",
    render: (row) => `${row.occurrence_count}×` },
];

const isSortField = (key: ColumnKey): key is SortField =>
  key !== "asset" && key !== "scanner" && key !== "cwe" && key !== "select";

/** Native checkbox with the tri-state the header needs ("some" → indeterminate, announced as mixed). */
function TriStateCheckbox({ state, label, onChange, disabled = false }: {
  state: PageSelectionState; label: string; onChange: (checked: boolean) => void; disabled?: boolean;
}) {
  return (
    <input
      type="checkbox"
      ref={(el) => { if (el) el.indeterminate = state === "some"; }}
      checked={state === "all"}
      onChange={(e) => onChange(e.target.checked)}
      disabled={disabled}
      aria-label={label}
      className="h-4 w-4 cursor-pointer accent-primary disabled:cursor-not-allowed"
    />
  );
}

// --------------------------------------------------------------------------
// List page
// --------------------------------------------------------------------------
export function FindingsPage({ initialFindingId = null, onSelect, query, onQueryChange }: FindingsPageProps) {
  const { user } = useAuth();
  const toast = useToast();
  const canBulk = can(user?.role, "triageFindings");

  // Filters live in the hash query when the shell passes `onQueryChange` (deep links); local otherwise.
  const [ownQuery, setOwnQuery] = useState(query ?? "");
  const currentQuery = onQueryChange ? (query ?? "") : ownQuery;
  const filters = useMemo(() => parseFindingFilters(currentQuery), [currentQuery]);
  // The list follows the shared project selection like every other screen
  // (2026-11-26); no selection means every project the user can access.
  const { projectId, project, select: selectProject, canBrowse } = useProject();
  const filterKey = `${serialiseFindingFilters(filters)}|${projectId ?? ""}`;
  const setFilters = (next: FindingFilters) => {
    const q = serialiseFindingFilters(next);
    if (onQueryChange) onQueryChange(q);
    else setOwnQuery(q);
  };
  const update = (patch: Partial<FindingFilters>) => setFilters({ ...filters, ...patch });

  // Paging and bulk selection belong to one filter set: a new filter starts at page 1 with nothing selected.
  const [paging, setPaging] = useState({ key: filterKey, offset: 0 });
  const offset = paging.key === filterKey ? paging.offset : 0;
  const setOffset = (next: number) => setPaging({ key: filterKey, offset: next });
  const [picked, setPicked] = useState<{ key: string; ids: readonly string[] }>({ key: filterKey, ids: NO_IDS });
  const selectedIds = picked.key === filterKey ? picked.ids : NO_IDS;
  const [capNotice, setCapNotice] = useState(false);
  const applySelection = (change: SelectionChange) => {
    setPicked({ key: filterKey, ids: change.selection });
    setCapNotice(change.capped);
  };

  // Text drafts follow the URL when it changes (back/forward, dashboard deep link).
  const [searchDraft, setSearchDraft] = useState(filters.search);
  const [cweDraft, setCweDraft] = useState(filters.cwe_id);
  const [cweTouched, setCweTouched] = useState(false);
  const [seen, setSeen] = useState({ search: filters.search, cwe: filters.cwe_id });
  if (seen.search !== filters.search || seen.cwe !== filters.cwe_id) {
    setSeen({ search: filters.search, cwe: filters.cwe_id });
    setSearchDraft(filters.search);
    setCweDraft(filters.cwe_id);
    setCweTouched(false);
  }
  const cweCheck = checkCwe(cweDraft);
  const cweError = cweTouched && cweCheck.ok === false ? cweCheck.message : null;

  const [grouped, setGrouped] = useState(false);
  const [collapsed, setCollapsed] = useState<ReadonlySet<string>>(() => new Set());
  const [bulkResult, setBulkResult] = useState<BulkSummary | null>(null);

  const [ownSelection, setOwnSelection] = useState<string | null>(initialFindingId);
  // Controlled by the route when the shell passes `onSelect`; local otherwise.
  const selectedId = onSelect ? initialFindingId : ownSelection;
  const select = (id: string | null) => (onSelect ? onSelect(id) : setOwnSelection(id));

  const params = { ...findingListParams(filters, PAGE_SIZE, offset), project_id: projectId ?? undefined };
  const findings = useResource<Page<FindingSummaryItem>>(JSON.stringify(params), (signal) => listFindings(params, signal));
  const page = findings.state;
  const rows = page.kind === "ready" ? page.data.items : [];
  const pageIds = rows.map((r) => r.id);

  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    update({ search: searchDraft.trim().slice(0, MAX_SEARCH_LENGTH) });
  };

  const submitCwe = (event: FormEvent) => {
    event.preventDefault();
    setCweTouched(true);
    if (!cweCheck.ok) return;
    setCweDraft(cweCheck.value);
    update({ cwe_id: cweCheck.value });
  };

  const clearFilters = () => {
    setSearchDraft("");
    setCweDraft("");
    setCweTouched(false);
    setFilters(DEFAULT_FINDING_FILTERS);
  };

  const total = page.kind === "ready" ? page.data.total : 0;
  const filtered = hasActiveFilters(filters);

  const selectColumn = (scopeIds: readonly string[], scopeLabel: string): Column<FindingSummaryItem, ColumnKey> => ({
    key: "select",
    header: (
      <TriStateCheckbox state={pageSelectionState(selectedIds, scopeIds)} label={`Select all ${scopeLabel}`}
                        onChange={(checked) => applySelection(setPageSelection(selectedIds, scopeIds, checked))} />
    ),
    headerClassName: "w-8",
    className: "w-8",
    render: (row) => (
      <input
        type="checkbox"
        checked={selectedIds.includes(row.id)}
        onChange={(e) => applySelection(toggleSelection(selectedIds, row.id, e.target.checked))}
        // The row itself opens the detail panel; the checkbox must not.
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => e.stopPropagation()}
        aria-label={`Select finding: ${row.title}`}
        className="h-4 w-4 cursor-pointer accent-primary"
      />
    ),
  });

  const renderTable = (tableRows: FindingSummaryItem[], caption: string, scopeLabel: string) => (
    <Table
      rows={tableRows}
      columns={canBulk ? [selectColumn(tableRows.map((r) => r.id), scopeLabel), ...COLUMNS] : COLUMNS}
      rowKey={(row) => row.id}
      caption={caption}
      sort={{ key: filters.sort, order: filters.order }}
      onSort={(next) => { if (isSortField(next.key)) update({ sort: next.key, order: next.order }); }}
      selectedKey={selectedId}
      onRowClick={(row) => select(row.id)}
    />
  );

  const groups = grouped ? groupByCwe(rows) : [];

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Vulnerabilities</h2>
          <p className="mt-1 text-sm text-text-muted">
            Findings ingested from completed scans. One row per unique issue on an asset; repeat
            detections update the same row.
          </p>
          <p className="mt-1 text-xs text-text-dim" aria-live="polite">
            {projectId
              ? <>Showing findings for <span className="text-text-main">{project?.name ?? "the selected project"}</span>.{" "}
                  {canBrowse && <button type="button" className="text-primary hover:underline" onClick={() => selectProject(null)}>Show all projects</button>}</>
              : "Showing findings for every project you can access."}
          </p>
        </div>
        <Button size="sm" variant="ghost" onClick={findings.reload}
                icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}>
          Refresh
        </Button>
      </div>

      <AiSummaryPanel key={projectId ?? "all"} feature="finding_summary" projectId={projectId} projectName={project?.name ?? null} />

      {projectId
        ? <ProjectAttackMap key={`map:${projectId}`} projectId={projectId} projectName={project?.name ?? null} />
        : <p className="rounded-card border border-dashed border-border-strong px-5 py-3 text-xs text-text-muted">Select a project to draw its attack path map.</p>}

      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-3">
          <form onSubmit={submitSearch} className="flex items-center gap-2">
            <label className="flex items-center gap-2 rounded-lg border border-border bg-surface-base px-2.5 py-1.5 text-xs">
              <Search className="h-3.5 w-3.5 text-text-dim" aria-hidden="true" />
              <input
                type="search"
                value={searchDraft}
                onChange={(e) => setSearchDraft(e.target.value)}
                placeholder="Search title, location, rule id"
                maxLength={MAX_SEARCH_LENGTH}
                aria-label="Search findings"
                className="w-40 bg-transparent text-text-main placeholder:text-text-dim focus:outline-none sm:w-56"
              />
            </label>
            <Button size="sm" type="submit">Search</Button>
          </form>
          <FilterSelect label="Severity" value={filters.severity} onChange={(v) => update({ severity: v })} placeholder="All"
                        options={SEVERITIES.map((s) => ({ value: s, label: severityLabel[s] }))} />
          <FilterSelect label="Status" value={filters.status} onChange={(v) => update({ status: v })} placeholder="All"
                        options={STATUSES.map((s) => ({ value: s, label: statusLabel[s] }))} />
          <FilterSelect label="Category" value={filters.module} onChange={(v) => update({ module: v })} placeholder="All"
                        options={FINDING_MODULES.map((m) => ({ value: m, label: MODULE_LABELS[m] }))} />
          <FilterSelect label="Scanner" value={filters.scanner} onChange={(v) => update({ scanner: v })} placeholder="All"
                        options={FINDING_SCANNERS.map((s) => ({ value: s, label: scannerLabel[s] ?? s }))} />
          <form onSubmit={submitCwe} className="flex items-start gap-2" noValidate>
            <FormField label="CWE" error={cweError} hint="e.g. CWE-79; Enter to apply">
              {(field) => (
                <Input {...field} value={cweDraft} onChange={(e) => setCweDraft(e.target.value)} onBlur={() => setCweTouched(true)}
                       placeholder="CWE-79" maxLength={12} spellCheck={false} autoComplete="off" className="w-28" />
              )}
            </FormField>
            <Button size="sm" type="submit" className="mt-[18px]">Apply</Button>
          </form>
          <FilterSelect<SortField> label="Sort" value={filters.sort} onChange={(v) => v && update({ sort: v })}
                        options={[{ value: "last_seen_at", label: "Last seen" }, { value: "first_seen_at", label: "First seen" },
                                  { value: "severity", label: "Severity" }, { value: "status", label: "Status" },
                                  { value: "title", label: "Title" }, { value: "occurrence_count", label: "Occurrences" }]} />
          <FilterSelect<"asc" | "desc"> label="Order" value={filters.order} onChange={(v) => v && update({ order: v })}
                        options={[{ value: "desc", label: "Descending" }, { value: "asc", label: "Ascending" }]} />
          <label className="flex items-center gap-2 pb-1.5 text-xs text-text-muted">
            <input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} className="h-4 w-4 accent-primary" />
            Group by CWE
          </label>
          {filtered && (
            <Button size="sm" variant="ghost" onClick={clearFilters} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>
              Clear filters
            </Button>
          )}
        </div>

        {/* Always mounted so screen readers announce the bulk result when it appears. */}
        <div role="status" aria-live="polite" aria-atomic="true">
          {bulkResult && <BulkResultSummary summary={bulkResult} onDismiss={() => setBulkResult(null)} />}
        </div>

        {page.kind === "loading" && <LoadingState>Loading findings…</LoadingState>}
        {page.kind === "error" && <ErrorState inline message={page.message} onRetry={findings.reload} />}
        {page.kind === "ready" && rows.length === 0 && (
          <EmptyState>
            {total === 0 && !filtered
              ? "No findings have been ingested yet. Completed scans populate this list automatically."
              : "No findings match these filters."}
          </EmptyState>
        )}
        {page.kind === "ready" && rows.length > 0 && !grouped && renderTable(rows, "Findings", "findings on this page")}
        {page.kind === "ready" && rows.length > 0 && grouped && (
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-5 py-2 text-[11px] text-text-dim">
              <span>{groups.length} CWE group{groups.length === 1 ? "" : "s"} on this page (grouping covers the {rows.length} rows shown, not every page).</span>
              {canBulk && (
                <label className="flex items-center gap-2 text-text-muted">
                  <TriStateCheckbox state={pageSelectionState(selectedIds, pageIds)} label="Select all findings on this page"
                                    onChange={(checked) => applySelection(setPageSelection(selectedIds, pageIds, checked))} />
                  <span aria-hidden="true">Select page</span>
                </label>
              )}
            </div>
            {groups.map((group) => (
              <CweGroupSection key={group.key} label={group.label} count={group.count} collapsed={collapsed.has(group.key)}
                               onToggle={() => setCollapsed((c) => toggleCollapsed(c, group.key))}>
                {renderTable(group.items, `Findings with ${group.label}`, `${group.label} findings on this page`)}
              </CweGroupSection>
            ))}
          </div>
        )}

        {page.kind === "ready" && (
          <Pagination total={total} limit={PAGE_SIZE} offset={offset} onOffsetChange={setOffset} />
        )}
      </Card>

      {canBulk && selectedIds.length > 0 && (
        <BulkActionBar
          selectedIds={selectedIds}
          visibleRows={rows}
          capNotice={capNotice}
          onClear={() => applySelection({ selection: [], capped: false })}
          onDone={(result, labels) => {
            const summary = summariseBulkResult(result, labels);
            setBulkResult(summary);
            applySelection({ selection: selectionAfterResult(selectedIds, result), capped: false });
            if (summary.failed === 0) toast.success("Statuses updated", summary.text);
            else toast.error("Some findings were not changed", summary.text);
            findings.reload();
          }}
        />
      )}

      {selectedId && (
        <FindingDetailPanel id={selectedId} onClose={() => select(null)} onChanged={findings.reload} />
      )}
    </div>
  );
}

function CweGroupSection({ label, count, collapsed, onToggle, children }: {
  label: string; count: number; collapsed: boolean; onToggle: () => void; children: ReactNode;
}) {
  const panelId = useId();
  return (
    <section className="border-t border-border">
      <h3>
        <button type="button" onClick={onToggle} aria-expanded={!collapsed} aria-controls={panelId}
                className="flex w-full items-center gap-2 px-5 py-2 text-left text-xs font-semibold text-text-main hover:bg-surface-raised/50 focus-visible:bg-surface-raised/50">
          {collapsed
            ? <ChevronRight className="h-3.5 w-3.5 text-text-dim" aria-hidden="true" />
            : <ChevronDown className="h-3.5 w-3.5 text-text-dim" aria-hidden="true" />}
          <span className="font-mono">{label}</span>
          <span className="rounded-full border border-border px-2 py-0.5 text-[11px] font-normal text-text-muted">
            {count} finding{count === 1 ? "" : "s"}
          </span>
          <span className="sr-only">{collapsed ? "(collapsed)" : "(expanded)"}</span>
        </button>
      </h3>
      <div id={panelId} hidden={collapsed}>{children}</div>
    </section>
  );
}

function BulkResultSummary({ summary, onDismiss }: { summary: BulkSummary; onDismiss: () => void }) {
  return (
    <div className="mx-5 mb-3 rounded-lg border border-border bg-surface-raised/40 px-3 py-2 text-xs">
      <div className="flex items-start justify-between gap-3">
        <p className="text-text-main">
          <span className="font-semibold">Bulk status change:</span> {summary.text}
        </p>
        <Button size="sm" variant="ghost" onClick={onDismiss} aria-label="Dismiss bulk result"
                icon={<X className="h-3.5 w-3.5" aria-hidden="true" />} />
      </div>
      {summary.failures.length > 0 && (
        <>
          <p className="mt-2 text-[11px] font-semibold text-text-main">Not changed (still selected so you can retry):</p>
          <ul className="mt-1 space-y-0.5 text-[11px] text-text-muted">
            {summary.failures.map((f) => (
              <li key={f.id} className="break-words">
                <span className="text-text-main">{f.label}</span> — Failed: {f.error}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

interface BulkActionBarProps {
  selectedIds: readonly string[];
  /** Rows on the current page (titles and statuses for the hint and the summary). */
  visibleRows: readonly FindingSummaryItem[];
  capNotice: boolean;
  onClear: () => void;
  onDone: (result: BulkStatusResult, labels: Record<string, string>) => void;
}

function BulkActionBar({ selectedIds, visibleRows, capNotice, onClear, onDone }: BulkActionBarProps) {
  const toast = useToast();
  const [status, setStatus] = useState<ApiFindingStatus | "">("");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [touched, setTouched] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const reasonRequired = bulkReasonRequired(status);
  const check = buildBulkRequest(selectedIds, status, reason, until);
  const untilCheck = status === "accepted_risk" ? riskAcceptanceUntil(until) : null;
  const reasonError = touched && status ? reasonProblem(status, reason) : null;
  const chosen = new Set(selectedIds);
  const visibleSelected = visibleRows.filter((r) => chosen.has(r.id));
  const offPage = selectedIds.length - visibleSelected.length;
  const blocked = blockedTransitions(visibleSelected, status);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (check.ok === false) return setMessage(check.message);
    setMessage(null);
    setConfirming(true);
  };

  const apply = async () => {
    if (!check.ok) return;
    setBusy(true);
    try {
      const result = await bulkUpdateStatus(check.body);
      const labels: Record<string, string> = {};
      for (const row of visibleRows) labels[row.id] = row.title;
      setConfirming(false);
      setTouched(false);
      if (result.failed === 0) setReason("");
      onDone(result, labels);
    } catch (error) {
      setConfirming(false);
      const text = errorMessage(error);
      setMessage(text);
      toast.error("Statuses not changed", text);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} noValidate aria-label="Bulk status change"
          className="sticky bottom-0 z-20 rounded-card border border-border-strong bg-surface-card px-5 py-3 shadow-card">
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-[9rem] pb-1.5">
          <p className="text-sm font-semibold text-text-main">{selectedIds.length} selected</p>
          {offPage > 0 && <p className="text-[11px] text-text-dim">{offPage} on other pages</p>}
        </div>
        <FormField label="New status" required>
          {(field) => (
            <Select {...field} value={status} placeholder="Select new status…" className="w-auto min-w-[11rem]"
                    onChange={(v) => { setStatus(v); setMessage(null); }}
                    options={STATUSES.map((s) => ({ value: s, label: `${statusLabel[s]}${bulkReasonRequired(s) ? " (reason required)" : ""}` }))} />
          )}
        </FormField>
        <FormField label="Reason" required={reasonRequired} error={reasonError}
                   hint={reasonRequired ? "Required for this status; recorded in each finding's history." : "Optional; recorded in each finding's history."}
                   className="min-w-[14rem] flex-1">
          {(field) => (
            <Textarea {...field} rows={2} value={reason} maxLength={MAX_BULK_REASON_LENGTH}
                      onChange={(e) => { setReason(e.target.value); setMessage(null); }} onBlur={() => setTouched(true)} />
          )}
        </FormField>
        {status === "accepted_risk" && (
          <FormField label="Accept until" error={untilCheck?.kind === "error" ? untilCheck.message : null}
                     hint="Optional. After this date the findings return to the active queue." className="w-44">
            {(field) => (
              <Input {...field} type="date" value={until} min={localDateString(new Date())}
                     onChange={(e) => { setUntil(e.target.value); setMessage(null); }} />
            )}
          </FormField>
        )}
        <div className="flex items-center gap-2 pb-0.5">
          <Button type="submit" size="sm" variant="primary" disabled={busy || !status}>
            {busy ? "Applying…" : "Apply"}
          </Button>
          <Button size="sm" variant="ghost" onClick={onClear} disabled={busy}>Clear selection</Button>
        </div>
      </div>
      {blocked > 0 && (
        <p className="mt-2 text-[11px] text-warning-fg">
          Note: {blocked} selected finding{blocked === 1 ? "" : "s"} on this page cannot move to {status ? statusLabel[status] : ""} from
          {blocked === 1 ? " its" : " their"} current status and will be reported as failed.
        </p>
      )}
      {capNotice && <p role="status" className="mt-2 text-[11px] text-warning-fg">Limit reached: {SELECTION_CAP_MESSAGE}</p>}
      {message && <p role="alert" className="mt-2 text-[11px] text-critical-fg">Error: {message}</p>}
      <ConfirmDialog
        open={confirming}
        title={`Change ${selectedIds.length} finding${selectedIds.length === 1 ? "" : "s"} to ${status ? statusLabel[status] : ""}?`}
        confirmLabel="Change statuses"
        busy={busy}
        onConfirm={() => void apply()}
        onCancel={() => setConfirming(false)}
      >
        <p className="text-sm text-text-muted">
          Each finding is checked on its own: ones that cannot move from their current status, or that you cannot change, are
          reported as failed and stay selected. Every change is recorded in the status history with your account
          {reason.trim() ? " and reason" : ""}, and changes what dashboards and reports show.
          {offPage > 0 ? ` ${offPage} of the selected findings are on other pages.` : ""} (Maximum {MAX_BULK_FINDINGS} per change.)
        </p>
      </ConfirmDialog>
    </form>
  );
}

// --------------------------------------------------------------------------
// Detail panel
// --------------------------------------------------------------------------
interface DetailBundle {
  finding: FindingDetail;
  occurrences: Page<FindingOccurrence>;
  history: FindingStatusChange[];
}

function FindingDetailPanel({ id, onClose, onChanged }: { id: string; onClose: () => void; onChanged: () => void }) {
  const { user } = useAuth();
  const bundle = useResource<DetailBundle>(`finding:${id}`, async (signal) => {
    const [finding, occurrences, history] = await Promise.all([
      getFinding(id, signal), listOccurrences(id, 20, 0, signal), getHistory(id, signal),
    ]);
    return { finding, occurrences, history };
  });
  const detail = bundle.state;
  const onUpdated = (f: FindingDetail) => {
    bundle.setData((current) => ({ ...current, finding: f }));
    getHistory(id).then((h) => bundle.setData((current) => ({ ...current, history: h }))).catch(() => undefined);
    onChanged();
  };

  return (
    <Card>
      <CardHeader
        title={detail.kind === "ready" ? detail.data.finding.title : "Finding"}
        description={detail.kind === "ready"
          ? `${scannerLabel[detail.data.finding.scanner] ?? detail.data.finding.scanner} · ${detail.data.finding.scanner_reference ?? "no rule id"} · ${shortId(detail.data.finding.id)}`
          : undefined}
        action={<Button size="sm" variant="ghost" onClick={onClose} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Close</Button>}
      />
      {detail.kind === "loading" && <LoadingState compact>Loading…</LoadingState>}
      {detail.kind === "error" && <ErrorState inline message={detail.message} onRetry={bundle.reload} />}
      {detail.kind === "ready" && (
        <DetailBody data={detail.data} canChange={can(user?.role, "triageFindings")} canComment={can(user?.role, "comment")} onUpdated={onUpdated} onStale={bundle.reload} />
      )}
    </Card>
  );
}

interface DetailBodyProps {
  data: DetailBundle;
  canChange: boolean;
  /** POST /findings/{id}/comments: analysts and admins (utils/permissions.ts). */
  canComment: boolean;
  onUpdated: (f: FindingDetail) => void;
  /** The server reported a newer status than the one shown: reload everything. */
  onStale: () => void;
}

function DetailBody({ data, canChange, canComment, onUpdated, onStale }: DetailBodyProps) {
  const f = data.finding;
  const sbomVulnerabilities = useModules().enabled.has("sbom-vulnerabilities");
  return (
    <div className="grid grid-cols-1 gap-6 px-5 py-4 lg:grid-cols-3">
      <div className="min-w-0 space-y-4 lg:col-span-2">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={severityLabel[f.severity]} />
          <StatusBadge status={statusLabel[f.status]} />
          <span className="text-xs text-text-dim">
            scanner said “{f.scanner_severity ?? "not provided"}” ({f.severity_source}) · confidence {f.confidence}
          </span>
        </div>
        <Facts rows={[
          ["Project", factText(f.project_name, "Unknown project")],
          ["Asset", `${f.asset.name} (${f.asset.target})`],
          ["Scanner", `${scannerLabel[f.scanner] ?? f.scanner} · rule ${factText(f.scanner_reference)}`],
          ["Location", factText(f.location)],
          ["CWE", factText(f.cwe_id)],
          ["CVE", factText(f.cve_ids)],
          ["CVSS", cvssText(f.cvss_score, f.cvss_version, f.cvss_vector)],
          ["First detected", formatDateTime(f.first_seen_at)],
          ["Last detected", formatDateTime(f.last_seen_at)],
          ["Occurrences", `${f.occurrence_count} detection(s) · reopened ${f.reopened_count}×`],
          ["Related", f.correlated_count ? `${f.correlated_count} finding(s) from other checks describe the same weakness` : NONE_RECORDED],
          ["Fingerprint", `${f.fingerprint} (v${f.fingerprint_version})`],
        ]} />
        <AttackPathChart finding={f} />
        <Section title="Description" text={f.description} />
        <Section title="Remediation guidance" text={f.remediation} />
        <div>
          <h4 className="mb-1 text-xs font-semibold text-text-main">References</h4>
          {f.references.length > 0 ? (
            <ul className="space-y-0.5 text-xs">
              {f.references.map((ref) => (
                <li key={ref}><a href={ref} target="_blank" rel="noopener noreferrer" className="break-all text-primary hover:underline">{ref}</a></li>
              ))}
            </ul>
          ) : <p className="text-xs italic text-text-dim">{NONE_RECORDED}</p>}
        </div>
        <EvidencePanel finding={f} occurrences={data.occurrences} />
        <AiFindingAssist key={f.id} findingId={f.id} />
        {sbomVulnerabilities && <SbomFindingEvidence finding={f} canChange={canChange} onUpdated={onUpdated} />}
      </div>

      <div className="min-w-0 space-y-5">
        {canChange ? (
          <StatusForm key={f.status} finding={f} onUpdated={onUpdated} onStale={onStale} />
        ) : (
          <p className="text-xs text-text-dim">Viewers can read findings; analysts and admins change their status.</p>
        )}
        <div>
          <h4 className="mb-1 text-xs font-semibold text-text-main">Status history</h4>
          {data.history.length === 0 ? <p className="text-xs italic text-text-dim">{NONE_RECORDED}</p> : (
            <ol className="space-y-1.5 text-xs">
              {data.history.slice().reverse().map((h) => (
                <li key={h.id} className="rounded-lg border border-border px-3 py-2">
                  <p className="text-text-main">{h.from_status ? statusLabel[h.from_status] : "Created"} → {statusLabel[h.to_status]}</p>
                  <p className="text-[11px] text-text-dim"><time dateTime={h.changed_at}>{formatDateTime(h.changed_at)}</time> · {h.changed_by_email ?? "system"}</p>
                  {h.reason && <p className="mt-0.5 whitespace-pre-wrap break-words text-[11px] text-text-muted">{h.reason}</p>}
                </li>
              ))}
            </ol>
          )}
        </div>
        <FindingComments findingId={f.id} canComment={canComment} />
      </div>
    </div>
  );
}

function Facts({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-[8rem_1fr]">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-text-dim">{label}</dt>
          <dd className={`break-words ${value === NOT_PROVIDED || value === NONE_RECORDED ? "italic text-text-dim" : "text-text-main"}`}>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Always rendered: "not provided" is information too. */
function Section({ title, text }: { title: string; text: string | null }) {
  return (
    <div>
      <h4 className="mb-1 text-xs font-semibold text-text-main">{title}</h4>
      {text && text.trim()
        ? <p className="whitespace-pre-wrap break-words text-xs text-text-muted">{text}</p>
        : <p className="text-xs italic text-text-dim">{text === null ? NOT_PROVIDED : NONE_RECORDED}</p>}
    </div>
  );
}

interface StatusFormProps {
  finding: FindingDetail;
  onUpdated: (f: FindingDetail) => void;
  onStale: () => void;
}

function StatusForm({ finding, onUpdated, onStale }: StatusFormProps) {
  const toast = useToast();
  const options = useMemo(() => transitionOptions(finding.status, true), [finding.status]);
  const [target, setTarget] = useState<ApiFindingStatus | "">("");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const option = options.find((o) => o.status === target);
  const problem = target ? reasonProblem(target, reason) : null;
  // The analyst picks a local calendar day; the acceptance runs to the end of
  // that day in their timezone (see utils/riskAcceptance.ts). Validated here
  // for a clear message, and again by the backend.
  const expiry = target === "accepted_risk" ? riskAcceptanceUntil(until) : { kind: "none" as const };

  const apply = async () => {
    if (!target) return;
    setBusy(true);
    setMessage(null);
    try {
      const updated = await updateStatus(finding.id, {
        status: target,
        reason: reason.trim() || undefined,
        risk_accepted_until: expiry.kind === "ok" ? expiry.iso : undefined,
        // Optimistic concurrency: refused with 409 if someone changed it first.
        expected_status: finding.status,
      });
      setConfirming(false);
      toast.success(`Status changed to ${statusLabel[updated.status]}`);
      onUpdated(updated);
    } catch (error) {
      setConfirming(false);
      if (isStaleConflict(error)) {
        toast.error("This finding changed while you were viewing it", "The latest version has been loaded. Review it before trying again.");
        onStale();
        return;
      }
      const text = errorMessage(error);
      setMessage(text);
      toast.error("Status not changed", text);
    } finally {
      setBusy(false);
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!target) return;
    if (expiry.kind === "error") return setMessage(expiry.message);
    if (problem) return setMessage(problem);
    if (option?.needsConfirmation) setConfirming(true);
    else void apply();
  };

  return (
    <form onSubmit={submit} className="space-y-2 rounded-lg border border-border p-3" noValidate>
      <h4 className="text-xs font-semibold text-text-main">Change status</h4>
      <p className="text-[11px] text-text-dim">Current: {statusLabel[finding.status]}</p>
      <select value={target} onChange={(e) => { setTarget(e.target.value as ApiFindingStatus | ""); setMessage(null); }}
              className={`${inputClass} w-full`} aria-label="New status">
        <option value="">Select new status…</option>
        {options.map((o) => (
          <option key={o.status} value={o.status}>{statusLabel[o.status]}{o.reasonRequired ? " (reason required)" : ""}</option>
        ))}
      </select>
      <textarea value={reason} onChange={(e) => { setReason(e.target.value); setMessage(null); }} maxLength={1000} rows={2}
                placeholder={option?.reasonRequired ? "Reason (required)" : "Reason (optional)"} aria-label="Reason"
                className={`${inputClass} w-full`} />
      {target === "accepted_risk" && (
        <label className="block text-[11px] text-text-dim">
          Acceptance expires (optional; until the end of that day, your local time)
          <input type="date" value={until} min={localDateString()} onChange={(e) => setUntil(e.target.value)}
                 aria-invalid={expiry.kind === "error"} className={`${inputClass} mt-1 w-full`} />
          {expiry.kind === "error" && <span className="mt-1 block text-critical-fg">{expiry.message}</span>}
        </label>
      )}
      {target && problem && reason.trim() !== "" && <p className="text-[11px] text-warning-fg">{problem}</p>}
      <Button type="submit" size="sm" variant="primary" disabled={busy || !target || Boolean(problem) || expiry.kind === "error"}>
        {busy ? "Saving…" : "Apply"}
      </Button>
      {message && <p role="alert" className="text-[11px] text-critical-fg">{message}</p>}
      <ConfirmDialog
        open={confirming}
        title={target === "open" ? "Reopen this finding?" : `Mark as ${target ? statusLabel[target] : ""}?`}
        confirmLabel={target === "open" ? "Reopen" : "Change status"}
        busy={busy}
        onConfirm={() => void apply()}
        onCancel={() => setConfirming(false)}
      >
        <p className="text-sm text-text-muted">
          {statusLabel[finding.status]} → {target ? statusLabel[target] : ""}. The change is recorded in the status history with your
          account{reason.trim() ? " and reason" : ""}, and changes what dashboards and reports show for this finding.
        </p>
      </ConfirmDialog>
    </form>
  );
}
