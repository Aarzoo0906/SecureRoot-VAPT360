/**
 * One VEX document of the selected project (Phase 2B): provenance as stated
 * (unverified), lifecycle, validation errors and warnings, correlation counts
 * and its statements with the reason each one was or was not applied.
 * Admins and analysts can withdraw it or re-correlate it with the current SBOM
 * inventory; both ask for confirmation. Viewers see it read-only.
 */
import { Ban, RefreshCw } from "lucide-react";
import { useState } from "react";
import { errorMessage, useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import { correlateVexDocument, getVexDocument, listVexStatements, withdrawVexDocument } from "../../services/sbomVex";
import { componentLabel, CORRELATION_STATUSES, CORRELATION_VIEW, justificationLabel, vexWhen as when, reasonText, refusalCode, VEX_MAX_REASON, vexErrorMessage } from "../../utils/sbomVex";
import { CorrelationBadge, LifecycleBadge, ProvenanceNote, VexStatusBadge } from "./SbomVexCommon";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Drawer } from "../ui/Drawer";
import { FormField, Textarea } from "../ui/FormField";
import { ResourceState } from "../ui/States";

interface Props {
  projectId: string;
  documentId: string | null;
  canWrite: boolean;
  onClose: () => void;
  onChanged: () => void;
  onOpenDocument: (id: string) => void;
}

export function SbomVexDocumentDetail({ projectId, documentId, canWrite, onClose, onChanged, onOpenDocument }: Props) {
  const toast = useToast();
  const doc = useResource(`vex-doc:${projectId}:${documentId ?? ""}`, (signal) => getVexDocument(documentId!, projectId, signal),
                          { enabled: documentId !== null });
  const statements = useResource(`vex-doc-statements:${projectId}:${documentId ?? ""}`,
                                 (signal) => listVexStatements({ projectId, documentId, limit: 200 }, signal),
                                 { enabled: documentId !== null && doc.data?.import_status === "completed" });
  const [confirm, setConfirm] = useState<"withdraw" | "correlate" | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async () => {
    if (!documentId || !confirm) return;
    setBusy(true);
    try {
      if (confirm === "withdraw") await withdrawVexDocument(documentId, projectId, reason || null);
      else await correlateVexDocument(documentId, projectId);
      toast.success(confirm === "withdraw" ? "Document withdrawn" : "Statements re-correlated");
      setConfirm(null);
      setReason("");
      doc.reload();
      statements.reload();
      onChanged();
    } catch (error) {
      setConfirm(null);
      toast.error(confirm === "withdraw" ? "Withdrawal failed" : "Re-correlation failed",
                  error instanceof ApiError ? vexErrorMessage(refusalCode(error.raw) ?? error.status) : errorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const d = doc.data;
  const footer = d && canWrite && d.import_status === "completed" ? (
    <div className="flex flex-wrap justify-end gap-2">
      <Button size="sm" variant="secondary" onClick={() => setConfirm("correlate")} disabled={busy || d.lifecycle_status === "withdrawn"}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}>Re-correlate</Button>
      <Button size="sm" variant="secondary" onClick={() => setConfirm("withdraw")} disabled={busy || d.lifecycle_status === "withdrawn"}
              icon={<Ban className="h-3.5 w-3.5" aria-hidden="true" />}>Withdraw</Button>
    </div>
  ) : undefined;

  return (
    <Drawer open={documentId !== null} onClose={onClose} size="lg" title={d?.file_name ?? "VEX document"} footer={footer}
            description="An imported VEX document, its validation result and how its statements were applied to this project.">
      <ResourceState state={doc.state} onRetry={doc.reload}>
        {(d) => (
          <div className="space-y-5">
            <dl className="grid gap-x-4 gap-y-1.5 text-xs sm:grid-cols-[max-content_1fr]">
              <dt className="text-text-dim">Import</dt>
              <dd className="text-text-main">
                {d.import_status === "completed" ? "Imported" : d.import_status === "failed" ? "Rejected (nothing applied)"
                  : d.import_status === "queued" ? "Queued for import" : "Processing"} · {when(d.created_at)}
                {d.reimport_of_id && <span className="block text-xs text-text-dim">Re-import of a withdrawn document; its statements are new and unreviewed.</span>}
                {d.import_status === "failed" && d.error_code && <span className="block text-xs text-text-dim">Reason: {vexErrorMessage(d.error_code)}</span>}
              </dd>
              <dt className="text-text-dim">Lifecycle</dt>
              <dd className="flex flex-wrap items-center gap-2"><LifecycleBadge lifecycle={d.lifecycle_status} />
                {d.superseded_by_id && <button type="button" className="text-primary hover:underline" onClick={() => onOpenDocument(d.superseded_by_id!)}>Open the newer version</button>}
                {d.withdrawn_at && <span className="text-text-muted">{when(d.withdrawn_at)}{d.withdrawal_reason ? ` — ${d.withdrawal_reason}` : ""}</span>}
              </dd>
              {d.format && <><dt className="text-text-dim">Format</dt><dd className="text-text-main">{d.format === "openvex" ? "OpenVEX" : "CycloneDX"} {d.spec_version}</dd></>}
              {d.source_document_id && <><dt className="text-text-dim">Document id</dt><dd className="font-mono break-all text-text-main">{d.source_document_id}</dd></>}
              {d.source_version !== null && <><dt className="text-text-dim">Version</dt><dd className="text-text-main">{d.source_version}</dd></>}
              {d.author && <><dt className="text-text-dim">Author (as stated)</dt><dd className="break-words text-text-main">{d.author}{d.author_role ? ` (${d.author_role})` : ""}</dd></>}
              {d.publisher && <><dt className="text-text-dim">Publisher (as stated)</dt><dd className="break-words text-text-main">{d.publisher}</dd></>}
              {d.issued_at && <><dt className="text-text-dim">Issued</dt><dd className="text-text-main">{when(d.issued_at)}</dd></>}
              <dt className="text-text-dim">SHA-256</dt><dd className="font-mono break-all text-text-muted">{d.document_sha256}</dd>
              <dt className="text-text-dim">Size</dt><dd className="text-text-muted">{d.file_size.toLocaleString()} bytes · {d.statement_count} statements</dd>
              {d.correlated_at && <><dt className="text-text-dim">Correlated</dt><dd className="text-text-muted">{when(d.correlated_at)}</dd></>}
            </dl>
            <ProvenanceNote />

            {d.import_status === "completed" && (
              <section aria-label="Correlation" className="flex flex-wrap gap-3">
                {CORRELATION_STATUSES.map((s) => (
                  <div key={s} className="rounded-lg border border-border px-3 py-2 text-xs">
                    <p className="text-text-dim">{CORRELATION_VIEW[s].label}</p>
                    <p className="text-lg font-semibold text-text-main">{d.correlation[s] ?? 0}</p>
                  </div>
                ))}
              </section>
            )}

            {(d.validation_errors.length > 0 || d.validation_warnings.length > 0) && (
              <section aria-label="Validation" className="space-y-1">
                <h3 className="text-sm font-semibold text-text-main">Validation</h3>
                <ul className="space-y-1 text-xs">
                  {d.validation_errors.map((i, n) => <li key={`e${n}`} className="break-words text-critical-fg">{i.code}{i.path ? ` at ${i.path}` : ""}: {i.message}</li>)}
                  {d.validation_warnings.map((i, n) => <li key={`w${n}`} className="break-words text-warning-fg">{i.code}{i.path ? ` at ${i.path}` : ""}: {i.message}</li>)}
                </ul>
              </section>
            )}

            {d.import_status === "completed" && (
              <section aria-label="Statements" className="space-y-2">
                <h3 className="text-sm font-semibold text-text-main">Statements</h3>
                <ResourceState state={statements.state} onRetry={statements.reload}>
                  {(page) => (
                    <ul className="divide-y divide-border rounded-lg border border-border text-xs">
                      {page.items.map((s) => (
                        <li key={s.id} className="space-y-1 px-3 py-2">
                          <p className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-text-main">{s.canonical_id}</span>
                            {s.canonical_id !== s.vulnerability_id && <span className="font-mono text-text-dim">({s.vulnerability_id})</span>}
                            <VexStatusBadge status={s.status} />
                            <CorrelationBadge status={s.correlation_status} />
                          </p>
                          <p className="font-mono break-all text-text-muted">{s.product_ref}</p>
                          {s.justification && <p className="text-text-muted">{justificationLabel(s.justification)}</p>}
                          {s.impact_statement && <p className="break-words text-text-muted">Impact: {s.impact_statement}</p>}
                          {s.action_statement && <p className="break-words text-text-muted">Action: {s.action_statement}</p>}
                          {s.correlation_reason && <p className="text-warning-fg">{reasonText(s.correlation_reason)}</p>}
                          {s.components.length > 0 && <p className="text-text-muted">Applies to {s.components.map((c) => componentLabel(c)).join(", ")}</p>}
                        </li>
                      ))}
                      {page.total > page.items.length && <li className="px-3 py-2 text-text-muted">Showing {page.items.length} of {page.total}; filter the Statements tab by this document to see the rest.</li>}
                    </ul>
                  )}
                </ResourceState>
              </section>
            )}
          </div>
        )}
      </ResourceState>
      <ConfirmDialog open={confirm === "withdraw"} title="Withdraw this VEX document?" confirmLabel="Withdraw" tone="danger" busy={busy}
                     onConfirm={run} onCancel={() => setConfirm(null)}>
        <p>Its statements stop counting in reconciliation. The document and its history are kept; analyst decisions that relied on it are flagged for review.</p>
        <FormField label="Reason (optional)" className="mt-3">
          {(field) => <Textarea {...field} value={reason} maxLength={VEX_MAX_REASON} onChange={(e) => setReason(e.target.value)} />}
        </FormField>
      </ConfirmDialog>
      <ConfirmDialog open={confirm === "correlate"} title="Re-correlate this document?" confirmLabel="Re-correlate" busy={busy}
                     onConfirm={run} onCancel={() => setConfirm(null)}>
        Its statements are matched again, by exact package URL or CPE only, against this project's current SBOM components.
      </ConfirmDialog>
    </Drawer>
  );
}
