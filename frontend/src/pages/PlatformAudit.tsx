/**
 * Platform Audit (Super Admin, 2026-11-26): GET /platform/audit-events, the
 * organisation-less audit trail (organisation lifecycle, Organisation Admin
 * status changes, worker lifecycle), newest first. Never an organisation's
 * own events. The endpoint returns a plain array without a total and has no
 * event-type parameter, so the page loads in steps ("Load more", one extra
 * row tells whether more exist) and filters the loaded events by type and
 * outcome in the browser. Metadata is shown via the shared AuditEventDrawer
 * (secret-looking keys masked, never raw JSON).
 */
import { ClipboardList, RefreshCw } from "lucide-react";
import { useState } from "react";
import { PageHeader, Pill } from "../components/admin/AdminUi";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { FilterSelect } from "../components/ui/FormField";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table } from "../components/ui/Table";
import { useResource } from "../hooks/useResource";
import type { AuditEvent } from "../services/auditEvents";
import { listPlatformAuditEvents, MAX_PLATFORM_AUDIT_PAGE } from "../services/platform";
import { formatDateTime } from "../utils/findings";
import {
  actorTypeLabel, AUDIT_PAGE_SIZE, auditPage, auditRequests, eventTypeLabel, eventTypeOptions, filterAuditEvents, outcomeTone,
} from "../utils/platformOverview";
import { AuditEventDrawer } from "./AuditActivity";

const OUTCOME_OPTIONS = [
  { value: "success", label: "Success" },
  { value: "failure", label: "Failure" },
  { value: "denied", label: "Denied" },
];

async function loadEvents(count: number, signal: AbortSignal) {
  const chunks: AuditEvent[][] = [];
  for (const req of auditRequests(count, MAX_PLATFORM_AUDIT_PAGE)) {
    const rows = await listPlatformAuditEvents(req, signal);
    chunks.push(rows);
    if (rows.length < req.limit) break;
  }
  return auditPage(chunks, count);
}

export function PlatformAuditPage() {
  const [count, setCount] = useState(AUDIT_PAGE_SIZE);
  const [eventType, setEventType] = useState("");
  const [outcome, setOutcome] = useState("");
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const events = useResource(`platform-audit:${count}`, (signal) => loadEvents(count, signal), { keepPreviousOnReload: true });

  // Keep the rows already shown visible while "Load more" fetches a larger window.
  const [shown, setShown] = useState<{ rows: AuditEvent[]; hasMore: boolean } | null>(null);
  if (events.state.kind === "ready" && events.state.data !== shown) setShown(events.state.data);
  const loadingMore = events.state.kind === "loading" && shown !== null;
  const state = loadingMore && shown ? { kind: "ready" as const, data: shown } : events.state;

  const filtered = Boolean(eventType || outcome);
  const clear = () => { setEventType(""); setOutcome(""); };

  return (
    <div className="space-y-4">
      <PageHeader title="Platform Audit"
                  description="Platform-level events only: organisations created or changed, Organisation Admin accounts activated or deactivated, and worker lifecycle. Each organisation's own trail stays private to it."
                  action={<Button size="sm" variant="ghost" onClick={events.reload} disabled={events.refreshing || events.state.kind === "loading"}
                                  icon={<RefreshCw className={`h-3.5 w-3.5 ${events.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>} />
      <Card>
        <ResourceState state={state} onRetry={events.reload} isEmpty={(d) => d.rows.length === 0}
                       empty={<EmptyState icon={<ClipboardList className="h-6 w-6" aria-hidden="true" />}>No platform audit events recorded yet.</EmptyState>}>
          {(data) => {
            const rows = filterAuditEvents(data.rows, { eventType, outcome });
            const typeOptions = eventTypeOptions(data.rows);
            return (
              <>
                <div className="flex flex-wrap items-end gap-3 border-b border-border px-5 py-3">
                  <FilterSelect label="Event type" value={eventType} options={typeOptions} placeholder="All event types" onChange={setEventType} />
                  <FilterSelect label="Outcome" value={outcome} options={OUTCOME_OPTIONS} placeholder="Any outcome" onChange={setOutcome} />
                  {filtered && <Button size="sm" variant="ghost" onClick={clear}>Clear filters</Button>}
                  <p className="pb-2 text-xs text-text-muted" aria-live="polite">
                    {filtered ? `${rows.length} of ${data.rows.length} loaded events match` : `${data.rows.length} events loaded`}
                    {data.hasMore ? "; filters apply to the loaded events" : ""}
                  </p>
                </div>
                {rows.length === 0 ? (
                  <EmptyState title="No loaded events match these filters"
                              action={<Button size="sm" variant="ghost" onClick={clear}>Clear filters</Button>}>
                    {data.hasMore ? "Older events may match; load more to search further back." : undefined}
                  </EmptyState>
                ) : (
                  <Table rows={rows} rowKey={(r) => r.id} caption="Platform audit events" onRowClick={(r: AuditEvent) => setSelected(r)}
                         selectedKey={selected?.id ?? null} columns={[
                    { key: "when", header: "Time", className: "whitespace-nowrap", render: (r) => <time dateTime={r.occurred_at}>{formatDateTime(r.occurred_at)}</time> },
                    { key: "type", header: "Event", render: (r) => (
                      <span className="block min-w-0">
                        <span className="block text-text-main">{eventTypeLabel(r.event_type)}</span>
                        <span className="block font-mono text-[11px] text-text-dim">{r.event_type}</span>
                      </span>
                    ) },
                    { key: "actor", header: "Actor type", hideBelow: "md", render: (r) => actorTypeLabel(r.actor_type) },
                    { key: "outcome", header: "Outcome", render: (r) => <Pill tone={outcomeTone(r.outcome)}>{r.outcome}</Pill> },
                    { key: "detail", header: "Detail", hideBelow: "lg", className: "max-w-md truncate", render: (r) => r.detail || "—" },
                  ]} />
                )}
                <div className="flex items-center justify-between gap-3 border-t border-border px-5 py-3 text-xs text-text-muted">
                  <span>{data.hasMore ? "Older events are available." : "All platform events are loaded."}</span>
                  {data.hasMore && (
                    <Button size="sm" variant="secondary" disabled={loadingMore} onClick={() => setCount((c) => c + AUDIT_PAGE_SIZE)}>
                      {loadingMore ? "Loading…" : "Load more"}
                    </Button>
                  )}
                </div>
              </>
            );
          }}
        </ResourceState>
      </Card>
      <AuditEventDrawer event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
