/**
 * Audit Activity (Organisation Admin): GET /audit-events for the own
 * organisation, newest first, filtered by event type, paged by offset.
 * The endpoint returns a plain array without a total, so the page asks for
 * one extra row to know whether a next page exists and never shows a total
 * it does not have. Metadata is shown as key/value rows with secret-looking
 * keys masked (utils/organization.ts `metadataRows`), never as raw JSON.
 */
import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { useState, type FormEvent } from "react";
import { DetailRow, PageHeader, Pill } from "../components/admin/AdminUi";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input } from "../components/ui/FormField";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table } from "../components/ui/Table";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { listAuditEvents, type AuditEvent } from "../services/auditEvents";
import { formatDateTime } from "../utils/findings";
import { cleanEventType, metadataRows } from "../utils/organization";

const PAGE = 50;

export function AuditActivityPage() {
  const [draft, setDraft] = useState("");
  const [eventType, setEventType] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  // Optional project filter (2026-11-26): off by default, because many events
  // (sign-ins, invitations, role changes) belong to the organisation, not a project.
  const { projectId, project } = useProject();
  const [onlyProject, setOnlyProject] = useState(false);
  const scopedProject = onlyProject && projectId ? projectId : undefined;
  const events = useResource(`audit:${eventType}:${scopedProject ?? ""}:${offset}`,
    (signal) => listAuditEvents({ event_type: eventType || undefined, project_id: scopedProject, limit: PAGE + 1, offset }, signal));

  const apply = (event: FormEvent) => {
    event.preventDefault();
    setEventType(cleanEventType(draft));
    setOffset(0);
  };

  return (
    <div className="space-y-4">
      <PageHeader title="Audit Activity" description="Security-relevant actions in your organisation: sign-ins, role changes, scans, reports and more." />
      <Card>
        <form onSubmit={apply} className="flex flex-wrap items-end gap-2 border-b border-border px-5 py-3" role="search">
          <FormField label="Event type" hint="Exact type, e.g. user.login or report.generated" className="w-64">
            {(field) => <Input {...field} value={draft} maxLength={64} placeholder="All event types" onChange={(e) => setDraft(e.target.value)} />}
          </FormField>
          <Button type="submit" size="sm" icon={<Search className="h-3.5 w-3.5" aria-hidden="true" />}>Apply</Button>
          {eventType && <Button size="sm" variant="ghost" onClick={() => { setDraft(""); setEventType(""); setOffset(0); }}>Clear</Button>}
          {projectId && (
            <label className="ml-auto flex items-center gap-2 pb-1 text-xs text-text-muted">
              <input type="checkbox" checked={onlyProject} onChange={(e) => { setOnlyProject(e.target.checked); setOffset(0); }} />
              Only events for {project?.name ?? "the selected project"}
            </label>
          )}
        </form>
        <ResourceState state={events.state} onRetry={events.reload} isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState>{eventType ? `No "${eventType}" events${offset ? " on this page" : ""}.` : "No audit events recorded yet."}</EmptyState>}>
          {(rows) => {
            const page = rows.slice(0, PAGE);
            const hasNext = rows.length > PAGE;
            return (
              <>
                <Table rows={page} rowKey={(r) => r.id} caption="Audit events" onRowClick={(r: AuditEvent) => setSelected(r)} selectedKey={selected?.id ?? null} columns={[
                  { key: "when", header: "When", className: "whitespace-nowrap", render: (r) => formatDateTime(r.occurred_at) },
                  { key: "type", header: "Event", render: (r) => <span className="font-mono text-text-main">{r.event_type}</span> },
                  { key: "outcome", header: "Outcome", render: (r) => <Pill tone={r.outcome === "success" ? "success" : r.outcome === "failure" || r.outcome === "denied" ? "danger" : "info"}>{r.outcome}</Pill> },
                  { key: "actor", header: "Actor", hideBelow: "md", render: (r) => r.actor_type },
                  { key: "detail", header: "Detail", hideBelow: "lg", className: "max-w-md truncate", render: (r) => r.detail },
                ]} />
                <nav aria-label="Pagination" className="flex items-center justify-between border-t border-border px-5 py-3 text-xs text-text-muted">
                  <span aria-live="polite">Showing {page.length ? offset + 1 : 0}–{offset + page.length}</span>
                  <div className="flex gap-2">
                    <Button size="sm" variant="ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}
                            icon={<ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />}>Previous</Button>
                    <Button size="sm" variant="ghost" disabled={!hasNext} onClick={() => setOffset(offset + PAGE)}>
                      Next <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>
                  </div>
                </nav>
              </>
            );
          }}
        </ResourceState>
      </Card>
      <AuditEventDrawer event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

/** Read-only detail of one audit event (shared with the platform view). */
export function AuditEventDrawer({ event, onClose }: { event: AuditEvent | null; onClose: () => void }) {
  const rows = metadataRows(event?.metadata);
  return (
    <Drawer open={event !== null} onClose={onClose} title={event?.event_type ?? "Audit event"} description={event ? formatDateTime(event.occurred_at) : undefined}>
      {event && (
        <div className="space-y-4">
          <dl>
            <DetailRow label="Outcome">{event.outcome}</DetailRow>
            <DetailRow label="Detail">{event.detail || "—"}</DetailRow>
            <DetailRow label="Actor">{event.actor_type}{event.actor_id ? <span className="block font-mono text-[11px] text-text-dim">{event.actor_id}</span> : null}</DetailRow>
            {event.worker_id && <DetailRow label="Worker"><span className="font-mono">{event.worker_id}</span></DetailRow>}
            {event.project_id && <DetailRow label="Project"><span className="font-mono">{event.project_id}</span></DetailRow>}
            {event.scan_job_id && <DetailRow label="Scan job"><span className="font-mono">{event.scan_job_id}</span></DetailRow>}
            {event.asset_id && <DetailRow label="Asset"><span className="font-mono">{event.asset_id}</span></DetailRow>}
          </dl>
          <div>
            <h3 className="mb-1 text-xs font-semibold text-text-main">Metadata</h3>
            {rows.length === 0 ? <p className="text-xs text-text-dim">None recorded.</p> : (
              <dl className="rounded-lg border border-border px-3">
                {rows.map((m) => <DetailRow key={m.key} label={m.key}><span className="font-mono text-[11px]">{m.value}</span></DetailRow>)}
              </dl>
            )}
            <p className="mt-2 text-[11px] text-text-dim">Values under keys that look like secrets are hidden; long values are shortened.</p>
          </div>
        </div>
      )}
    </Drawer>
  );
}
