import { RefreshCw, Search, X } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { FilterSelect, controlClass } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { errorMessage, useResource } from "../hooks/useResource";
import { canChangeFindings } from "../services/auth";
import {
  ALLOWED_TRANSITIONS,
  REASON_REQUIRED,
  SEVERITIES,
  STATUSES,
  getFinding,
  getHistory,
  listFindings,
  listOccurrences,
  updateStatus,
  type ApiFindingStatus,
  type ApiSeverity,
  type FindingDetail,
  type FindingOccurrence,
  type FindingStatusChange,
  type FindingSummaryItem,
  type Page,
  type SortField,
} from "../services/findings";
import { formatDateTime, scannerLabel, severityLabel, shortId, statusLabel } from "../utils/findings";
import { localDateString, riskAcceptanceUntil } from "../utils/riskAcceptance";

const PAGE_SIZE = 25;
const SCANNERS = ["nmap-discovery", "zap-baseline", "nuclei-api"];
const inputClass = controlClass;

interface Filters {
  severity: ApiSeverity | "";
  status: ApiFindingStatus | "";
  scanner: string;
  search: string;
  sort: SortField;
  order: "asc" | "desc";
}

const DEFAULT_FILTERS: Filters = { severity: "", status: "", scanner: "", search: "", sort: "last_seen_at", order: "desc" };

interface FindingsPageProps {
  /** Finding to show in the detail panel; comes from `#/vulnerabilities/<id>`. */
  initialFindingId?: string | null;
  /** Called when the user opens or closes the detail panel; the shell mirrors it into the hash. */
  onSelect?: (id: string | null) => void;
}

type ColumnKey = SortField | "asset" | "scanner";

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
  { key: "scanner", header: "Scanner", className: "text-text-muted", hideBelow: "md", render: (row) => scannerLabel[row.scanner] ?? row.scanner },
  { key: "first_seen_at", header: "First seen", sortable: true, className: "whitespace-nowrap text-text-muted", hideBelow: "xl",
    render: (row) => formatDateTime(row.first_seen_at) },
  { key: "last_seen_at", header: "Last seen", sortable: true, className: "whitespace-nowrap text-text-muted", hideBelow: "lg",
    render: (row) => formatDateTime(row.last_seen_at) },
  { key: "occurrence_count", header: "Seen", sortable: true, align: "right", className: "text-text-muted", hideBelow: "md",
    render: (row) => `${row.occurrence_count}×` },
];

const isSortField = (key: ColumnKey): key is SortField => key !== "asset" && key !== "scanner";

// --------------------------------------------------------------------------
// List page
// --------------------------------------------------------------------------
export function FindingsPage({ initialFindingId = null, onSelect }: FindingsPageProps) {
  const [filters, setFilters] = useState<Filters>(DEFAULT_FILTERS);
  const [searchDraft, setSearchDraft] = useState("");
  const [offset, setOffset] = useState(0);
  const [ownSelection, setOwnSelection] = useState<string | null>(initialFindingId);
  // Controlled by the route when the shell passes `onSelect`; local otherwise.
  const selectedId = onSelect ? initialFindingId : ownSelection;
  const select = (id: string | null) => (onSelect ? onSelect(id) : setOwnSelection(id));

  const params = {
    severity: filters.severity ? [filters.severity] : undefined,
    status: filters.status ? [filters.status] : undefined,
    scanner: filters.scanner || undefined,
    search: filters.search || undefined,
    sort: filters.sort,
    order: filters.order,
    limit: PAGE_SIZE,
    offset,
  };
  const findings = useResource<Page<FindingSummaryItem>>(JSON.stringify(params), (signal) => listFindings(params, signal));
  const page = findings.state;

  const update = (patch: Partial<Filters>) => {
    setFilters((current) => ({ ...current, ...patch }));
    setOffset(0);
  };

  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    update({ search: searchDraft.trim().slice(0, 100) });
  };

  const total = page.kind === "ready" ? page.data.total : 0;
  const filtered = Boolean(filters.severity || filters.status || filters.scanner || filters.search);

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Vulnerabilities</h2>
          <p className="mt-1 text-sm text-text-muted">
            Findings ingested from completed scans. One row per unique issue on an asset; repeat
            detections update the same row.
          </p>
        </div>
        <Button size="sm" variant="ghost" onClick={findings.reload}
                icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}>
          Refresh
        </Button>
      </div>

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
                maxLength={100}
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
          <FilterSelect label="Scanner" value={filters.scanner} onChange={(v) => update({ scanner: v })} placeholder="All"
                        options={SCANNERS.map((s) => ({ value: s, label: scannerLabel[s] ?? s }))} />
          <FilterSelect<SortField> label="Sort" value={filters.sort} onChange={(v) => v && update({ sort: v })}
                        options={[{ value: "last_seen_at", label: "Last seen" }, { value: "first_seen_at", label: "First seen" },
                                  { value: "severity", label: "Severity" }, { value: "status", label: "Status" },
                                  { value: "title", label: "Title" }, { value: "occurrence_count", label: "Occurrences" }]} />
          <FilterSelect<"asc" | "desc"> label="Order" value={filters.order} onChange={(v) => v && update({ order: v })}
                        options={[{ value: "desc", label: "Descending" }, { value: "asc", label: "Ascending" }]} />
          {filtered && (
            <Button size="sm" variant="ghost" onClick={() => { setSearchDraft(""); setFilters(DEFAULT_FILTERS); setOffset(0); }}
                    icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>
              Clear filters
            </Button>
          )}
        </div>

        {page.kind === "loading" && <LoadingState>Loading findings…</LoadingState>}
        {page.kind === "error" && <ErrorState inline message={page.message} onRetry={findings.reload} />}
        {page.kind === "ready" && page.data.items.length === 0 && (
          <EmptyState>
            {total === 0 && !filtered
              ? "No findings have been ingested yet. Completed scans populate this list automatically."
              : "No findings match these filters."}
          </EmptyState>
        )}
        {page.kind === "ready" && page.data.items.length > 0 && (
          <Table
            rows={page.data.items}
            columns={COLUMNS}
            rowKey={(row) => row.id}
            caption="Findings"
            sort={{ key: filters.sort, order: filters.order }}
            onSort={(next) => { if (isSortField(next.key)) update({ sort: next.key, order: next.order }); }}
            selectedKey={selectedId}
            onRowClick={(row) => select(row.id)}
          />
        )}

        {page.kind === "ready" && (
          <Pagination total={total} limit={PAGE_SIZE} offset={offset} onOffsetChange={setOffset} />
        )}
      </Card>

      {selectedId && (
        <FindingDetailPanel id={selectedId} onClose={() => select(null)} onChanged={findings.reload} />
      )}
    </div>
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
        <DetailBody data={detail.data} canChange={canChangeFindings(user)} onUpdated={onUpdated} />
      )}
    </Card>
  );
}

function DetailBody({ data, canChange, onUpdated }: { data: DetailBundle; canChange: boolean; onUpdated: (f: FindingDetail) => void }) {
  const f = data.finding;
  return (
    <div className="grid grid-cols-1 gap-6 px-5 py-4 lg:grid-cols-3">
      <div className="space-y-4 lg:col-span-2">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={severityLabel[f.severity]} />
          <StatusBadge status={statusLabel[f.status]} />
          <span className="text-xs text-text-dim">
            scanner said “{f.scanner_severity ?? "—"}” ({f.severity_source}) · confidence {f.confidence}
          </span>
        </div>
        <Facts rows={[
          ["Asset", `${f.asset.name} (${f.asset.target})`],
          ["Location", f.location ?? "—"],
          ["CWE / CVE", [f.cwe_id, ...f.cve_ids].filter(Boolean).join(", ") || "—"],
          ["CVSS", f.cvss_score ? `${f.cvss_score} (${f.cvss_version ?? "?"}) ${f.cvss_vector ?? ""}` : "—"],
          ["First seen", formatDateTime(f.first_seen_at)],
          ["Last seen", `${formatDateTime(f.last_seen_at)} · ${f.occurrence_count} occurrence(s) · reopened ${f.reopened_count}×`],
          ["Related", f.correlated_count ? `${f.correlated_count} finding(s) from other checks describe the same weakness` : "—"],
        ]} />
        <Section title="Description" text={f.description} />
        <Section title="Remediation" text={f.remediation} />
        {f.references.length > 0 && (
          <div>
            <h4 className="mb-1 text-xs font-semibold text-text-main">References</h4>
            <ul className="space-y-0.5 text-xs">
              {f.references.map((ref) => (
                <li key={ref}><a href={ref} target="_blank" rel="noopener noreferrer" className="break-all text-primary hover:underline">{ref}</a></li>
              ))}
            </ul>
          </div>
        )}
        <div>
          <h4 className="mb-1 text-xs font-semibold text-text-main">Evidence (latest, redacted)</h4>
          {f.evidence_excerpt ? (
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-surface-base p-3 font-mono text-[11px] text-text-muted">{f.evidence_excerpt}</pre>
          ) : <p className="text-xs text-text-dim">No excerpt stored.</p>}
          {f.evidence_sha256 && <p className="mt-1 font-mono text-[10px] text-text-dim">sha256 {f.evidence_sha256}</p>}
        </div>
      </div>

      <div className="space-y-5">
        {canChange ? (
          <StatusForm key={f.status} finding={f} onUpdated={onUpdated} />
        ) : (
          <p className="text-xs text-text-dim">Viewers can read findings; analysts and admins change their status.</p>
        )}
        <div>
          <h4 className="mb-1 text-xs font-semibold text-text-main">Status history</h4>
          <ol className="space-y-1.5 text-xs">
            {data.history.slice().reverse().map((h) => (
              <li key={h.id} className="rounded-lg border border-border px-3 py-2">
                <p className="text-text-main">{h.from_status ? statusLabel[h.from_status] : "—"} → {statusLabel[h.to_status]}</p>
                <p className="text-[11px] text-text-dim">{formatDateTime(h.changed_at)} · {h.changed_by_email ?? "system"}</p>
                {h.reason && <p className="mt-0.5 text-[11px] text-text-muted">{h.reason}</p>}
              </li>
            ))}
          </ol>
        </div>
        <div>
          <h4 className="mb-1 text-xs font-semibold text-text-main">Occurrences ({data.occurrences.total})</h4>
          <ol className="space-y-1.5 text-xs">
            {data.occurrences.items.map((o) => (
              <li key={o.id} className="rounded-lg border border-border px-3 py-2">
                <p className="text-text-main">{formatDateTime(o.seen_at)} · <SeverityBadge severity={severityLabel[o.severity]} /></p>
                <p className="font-mono text-[11px] text-text-dim">job {shortId(o.scan_job_id)}{o.scanner_version ? ` · v${o.scanner_version}` : ""}</p>
              </li>
            ))}
          </ol>
        </div>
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
          <dd className="break-words text-text-main">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Section({ title, text }: { title: string; text: string | null }) {
  if (!text) return null;
  return (
    <div>
      <h4 className="mb-1 text-xs font-semibold text-text-main">{title}</h4>
      <p className="whitespace-pre-wrap text-xs text-text-muted">{text}</p>
    </div>
  );
}

function StatusForm({ finding, onUpdated }: { finding: FindingDetail; onUpdated: (f: FindingDetail) => void }) {
  const options = useMemo(() => ALLOWED_TRANSITIONS[finding.status], [finding.status]);
  const [target, setTarget] = useState<ApiFindingStatus | "">("");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  const reasonRequired = target !== "" && REASON_REQUIRED.includes(target);
  // The analyst picks a local calendar day; the acceptance runs to the end of
  // that day in their timezone (see utils/riskAcceptance.ts). Validated here
  // for a clear message, and again by the backend.
  const expiry = target === "accepted_risk" ? riskAcceptanceUntil(until) : { kind: "none" as const };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!target) return;
    if (expiry.kind === "error") {
      setMessage({ kind: "error", text: expiry.message });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      const updated = await updateStatus(finding.id, {
        status: target,
        reason: reason.trim() || undefined,
        risk_accepted_until: expiry.kind === "ok" ? expiry.iso : undefined,
      });
      setMessage({ kind: "ok", text: `Status changed to ${statusLabel[updated.status]}.` });
      onUpdated(updated);
    } catch (error) {
      setMessage({ kind: "error", text: errorMessage(error) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-2 rounded-lg border border-border p-3">
      <h4 className="text-xs font-semibold text-text-main">Change status</h4>
      <select value={target} onChange={(e) => setTarget(e.target.value as ApiFindingStatus | "")} className={`${inputClass} w-full`} aria-label="New status">
        <option value="">Select new status…</option>
        {options.map((s) => <option key={s} value={s}>{statusLabel[s]}</option>)}
      </select>
      <textarea value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} rows={2}
                placeholder={reasonRequired ? "Reason (required)" : "Reason (optional)"} aria-label="Reason"
                className={`${inputClass} w-full`} />
      {target === "accepted_risk" && (
        <label className="block text-[11px] text-text-dim">
          Acceptance expires (optional; until the end of that day, your local time)
          <input type="date" value={until} min={localDateString()} onChange={(e) => setUntil(e.target.value)}
                 aria-invalid={expiry.kind === "error"} className={`${inputClass} mt-1 w-full`} />
          {expiry.kind === "error" && <span className="mt-1 block text-red-300">{expiry.message}</span>}
        </label>
      )}
      <Button type="submit" size="sm" variant="primary"
              disabled={busy || !target || (reasonRequired && reason.trim().length < 3) || expiry.kind === "error"}>
        {busy ? "Saving…" : "Apply"}
      </Button>
      {message && (
        <p role={message.kind === "error" ? "alert" : "status"}
           className={`text-[11px] ${message.kind === "error" ? "text-red-300" : "text-emerald-300"}`}>{message.text}</p>
      )}
    </form>
  );
}
