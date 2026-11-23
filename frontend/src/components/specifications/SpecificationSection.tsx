/**
 * "OpenAPI specification" section of an `api` asset's drawer: current
 * version (hash, counts, servers vs. asset), import, inventory, version
 * history, archive (admin). Reads `GET /assets/{id}/specifications`; every
 * write goes through the import drawer or the archive dialog.
 */
import { Archive, FileJson, History, RefreshCw } from "lucide-react";
import { useState } from "react";
import { useAuth } from "../../hooks/useAuth";
import { useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import type { Asset } from "../../services/assets";
import { canChangeFindings, canManageClients } from "../../services/auth";
import { archiveSpecification, getSpecificationInventory, listSpecifications, type Specification } from "../../services/specifications";
import { formatDateTime } from "../../utils/findings";
import { comparisonLabel, specErrorMessage } from "../../utils/specifications";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { FormField, Textarea } from "../ui/FormField";
import { Pagination } from "../ui/Pagination";
import { EmptyState, LoadingState, ResourceState } from "../ui/States";
import { InventoryTable } from "./InventoryTable";
import { SpecificationImportDrawer } from "./SpecificationImportDrawer";

const TONE = { ok: "text-emerald-300", warn: "text-amber-200", dim: "text-text-dim", bad: "text-red-300" } as const;
const PAGE = 25;

export function SpecificationSection({ asset }: { asset: Asset }) {
  const { user } = useAuth();
  const toast = useToast();
  const canImport = canChangeFindings(user);     // analyst or admin — the guard of POST /assets/{id}/specifications
  const canArchive = canManageClients(user);     // admin — the guard of POST /specifications/{id}/archive
  const [version, setVersion] = useState(0);
  const [showArchived, setShowArchived] = useState(false);
  const [importing, setImporting] = useState(false);
  const [archiving, setArchiving] = useState<Specification | null>(null);
  const [reason, setReason] = useState("");
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [archiveError, setArchiveError] = useState<string | null>(null);
  const [offset, setOffset] = useState(0);

  const specs = useResource(`specs:${asset.id}:${showArchived}:${version}`, (signal) => listSpecifications(asset.id, showArchived, signal), { keepPreviousOnReload: true });
  const current = (specs.data ?? []).find((s) => s.is_current) ?? null;
  const inventory = useResource(`spec-inv:${current?.id ?? ""}:${offset}`, (signal) => getSpecificationInventory(current!.id, { limit: PAGE, offset }, signal), { enabled: current !== null, keepPreviousOnReload: true });
  const refresh = () => setVersion((n) => n + 1);

  const confirmArchive = async () => {
    if (!archiving || archiveBusy) return;
    setArchiveBusy(true); setArchiveError(null);
    try {
      await archiveSpecification(archiving.id, reason.trim());
      toast.success(`Specification version ${archiving.version} archived.`);
      setArchiving(null); setReason(""); refresh();
    } catch (err) {
      setArchiveError(specErrorMessage(err instanceof ApiError ? err : null, "archive"));
    } finally { setArchiveBusy(false); }
  };

  return (
    <section aria-labelledby="spec-title" className="rounded-lg border border-border p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="spec-title" className="flex items-center gap-2 text-xs font-semibold text-text-main"><FileJson className="h-4 w-4 text-text-dim" aria-hidden="true" />OpenAPI specification</h3>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="ghost" onClick={refresh} icon={<RefreshCw className={`h-3.5 w-3.5 ${specs.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canImport && <Button size="sm" variant="primary" onClick={() => setImporting(true)}>{current ? "Import new version" : "Import specification"}</Button>}
        </div>
      </div>
      <p className="mt-1 text-[11px] text-text-dim">Documentation for this API, stored as a redacted canonical copy with append-only versions. It is used for the offline OpenAPI checks and for review; it never changes the asset, its scope or what any scanner contacts.{asset.attributes.spec_url ? <> The registered spec URL (<span className="font-mono">{String(asset.attributes.spec_url)}</span>) is a label only; the platform does not fetch it.</> : null}</p>

      <ResourceState state={specs.state} onRetry={refresh} compact loading={<LoadingState>Loading specifications…</LoadingState>}>
        {(rows) => (
          <div className="mt-3 space-y-4 text-xs">
            {current ? (
              <div className="rounded-lg border border-border bg-surface-base/40 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-medium text-text-main">Current: version {current.version} · OpenAPI {current.spec_version}{current.title ? ` · ${current.title}` : ""}</p>
                  <p className="text-text-dim">imported {formatDateTime(current.created_at)}{current.label ? ` · ${current.label}` : ""}</p>
                </div>
                <dl className="mt-2 grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1">
                  <dt className="text-text-dim">SHA-256</dt><dd className="break-all font-mono text-text-main">{current.content_sha256}</dd>
                  <dt className="text-text-dim">Size / format</dt><dd className="text-text-main">{current.size_bytes.toLocaleString()} bytes · {current.source_format.toUpperCase()} as submitted, stored as canonical JSON</dd>
                  <dt className="text-text-dim">Inventory</dt><dd className="text-text-main">{current.path_count} path(s), {current.operation_count} operation(s){current.validation_summary.inventory_truncated ? " (truncated)" : ""}</dd>
                  <dt className="text-text-dim">Validation</dt><dd className="text-text-main">{current.validation_status.replace(/_/g, " ")} · {current.validation_summary.warning_count} warning(s) · {current.redaction_count} value(s) redacted</dd>
                  <dt className="text-text-dim">Servers</dt>
                  <dd>
                    {current.servers.length === 0 ? <span className="text-text-dim">none declared (relative “/” = the asset URL)</span> : (
                      <ul className="space-y-0.5">{current.servers.map((s, i) => <li key={i}><span className="break-all font-mono text-text-main">{s.url}</span> — <span className={TONE[comparisonLabel[s.comparison].tone]}>{comparisonLabel[s.comparison].label}</span></li>)}</ul>
                    )}
                  </dd>
                </dl>
                <div className="mt-3">
                  <h4 className="font-medium text-text-main">Endpoint inventory</h4>
                  <ResourceState state={inventory.state} onRetry={inventory.reload} compact>
                    {(page) => (
                      <>
                        <InventoryTable rows={page.items} dense />
                        {page.total > PAGE && <div className="mt-2"><Pagination total={page.total} limit={PAGE} offset={offset} onOffsetChange={setOffset} noun="operations" /></div>}
                      </>
                    )}
                  </ResourceState>
                </div>
              </div>
            ) : (
              <EmptyState compact icon={<FileJson className="h-6 w-6" aria-hidden="true" />} title="No specification imported">{canImport ? "Import the OpenAPI document (JSON or YAML) to review its servers and endpoints and to enable the offline OpenAPI checks." : "Analysts and administrators can import one."}</EmptyState>
            )}

            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="flex items-center gap-1.5 font-medium text-text-main"><History className="h-3.5 w-3.5 text-text-dim" aria-hidden="true" />Version history</h4>
                <label className="flex items-center gap-1 text-text-dim"><input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />Show archived</label>
              </div>
              {rows.length === 0 ? <p className="mt-1 text-text-dim">No versions{showArchived ? "" : " (archived versions hidden)"}.</p> : (
                <ul className="mt-1 divide-y divide-border rounded-lg border border-border">
                  {rows.map((s) => (
                    <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5">
                      <span className="text-text-main">v{s.version} <span className="text-text-dim">· {formatDateTime(s.created_at)} · {s.operation_count} op(s) · <span className="font-mono">{s.content_sha256.slice(0, 12)}…</span>{s.label ? ` · ${s.label}` : ""}</span></span>
                      <span className="flex items-center gap-2">
                        {s.is_current ? <span className="rounded-full border border-success/40 bg-success/10 px-2 text-[10px] text-emerald-300">current</span>
                          : s.archived_at ? <span className="rounded-full border border-border px-2 text-[10px] text-text-dim" title={s.archive_reason ?? ""}>archived</span>
                          : <span className="rounded-full border border-border px-2 text-[10px] text-text-dim">superseded</span>}
                        {canArchive && !s.archived_at && <Button size="sm" variant="ghost" onClick={() => { setArchiving(s); setReason(""); setArchiveError(null); }} icon={<Archive className="h-3.5 w-3.5" aria-hidden="true" />}>Archive</Button>}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </ResourceState>

      {importing && <SpecificationImportDrawer asset={asset} onClose={() => setImporting(false)} onImported={() => { setImporting(false); setOffset(0); refresh(); }} />}
      {archiving && (
        <ConfirmDialog open title={`Archive specification v${archiving.version}?`} tone="danger" confirmLabel="Archive" busy={archiveBusy} confirmDisabled={reason.trim().length < 3}
                       onConfirm={confirmArchive} onCancel={() => { if (!archiveBusy) { setArchiving(null); setArchiveError(null); } }}>
          <p>The version stays in the history as archived and can no longer be the current specification. Nothing is physically deleted. If it is the current version, the asset will have no current specification until a new one is imported.</p>
          <div className="mt-3"><FormField label="Reason" required>{(c) => <Textarea {...c} value={reason} onChange={(e) => setReason(e.target.value)} rows={2} maxLength={200} disabled={archiveBusy} />}</FormField></div>
          {archiveError && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-amber-200">{archiveError}</p>}
        </ConfirmDialog>
      )}
    </section>
  );
}
