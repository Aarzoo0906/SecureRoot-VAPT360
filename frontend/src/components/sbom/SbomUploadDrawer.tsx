/**
 * Upload an SBOM to the selected project (POST /api/v1/sbom/documents).
 *
 * The file is sent as the raw request body through the shared authenticated
 * client; the backend detects the format from the bytes and validates it, so
 * the client checks only the size. The import is synchronous on the server
 * (large documents take tens of seconds): the request has a 10-minute
 * timeout and can be cancelled. Progress is shown by stage, because the
 * browser's fetch API reports no upload byte progress.
 */
import { AlertTriangle, CheckCircle2, FileUp, Loader2, UploadCloud, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type DragEvent } from "react";
import { listProjectAssets } from "../../services/assets";
import { describeUploadError, uploadSbomDocument, type SbomDocumentDetail, type SbomIssue, type UploadFailure } from "../../services/sbom";
import { checkSelectedFile, formatBytes, formatLabel, SBOM_ABSOLUTE_MAX_BYTES, SBOM_DEFAULT_MAX_BYTES } from "../../utils/sbom";
import { ASSET_PAGE_MAX } from "../../hooks/useAssetNames";
import { useResource } from "../../hooks/useResource";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Select } from "../ui/FormField";
import { ImportStatusBadge } from "./SbomBadges";

interface Props {
  open: boolean;
  projectId: string;
  projectName: string;
  onClose: () => void;
  /** Called after a document was stored (completed or failed), so lists can refresh. */
  onStored: () => void;
  onOpenDocument: (id: string) => void;
}

type Phase =
  | { kind: "idle" }
  | { kind: "uploading"; startedAt: number }
  | { kind: "done"; document: SbomDocumentDetail }
  | { kind: "error"; failure: UploadFailure };

function IssueList({ title, issues, tone }: { title: string; issues: SbomIssue[]; tone: "critical" | "warning" }) {
  if (!issues.length) return null;
  const colour = tone === "critical" ? "text-critical-fg" : "text-warning-fg";
  return (
    <div>
      <h4 className={`text-xs font-semibold uppercase tracking-wide ${colour}`}>{title} ({issues.length})</h4>
      <ul className="mt-1 max-h-48 space-y-1 overflow-y-auto text-xs text-text-muted">
        {issues.map((issue, i) => (
          <li key={`${issue.code}-${i}`}>
            <code className="rounded bg-surface-raised px-1 py-0.5 text-[11px] text-text-main">{issue.code}</code>{" "}
            {issue.message}{issue.path ? <span className="text-text-muted/70"> — {issue.path}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function SbomUploadDrawer({ open, projectId, projectName, onClose, onStored, onOpenDocument }: Props) {
  const [file, setFile] = useState<File | null>(null);
  const [assetId, setAssetId] = useState<string>("");
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const [dragging, setDragging] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const inputRef = useRef<HTMLInputElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  const assets = useResource(`sbom-upload-assets:${projectId}`, (signal) => listProjectAssets(projectId, { limit: ASSET_PAGE_MAX }, signal),
                             { enabled: open && !!projectId });

  const uploading = phase.kind === "uploading";
  const check = file ? checkSelectedFile(file) : null;

  useEffect(() => {
    if (!uploading) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [uploading]);

  const reset = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setFile(null);
    setAssetId("");
    setPhase({ kind: "idle" });
  };

  const close = () => {
    if (uploading) return;
    reset();
    onClose();
  };

  const choose = (selected: File | null | undefined) => {
    if (!selected || uploading) return;
    setFile(selected);
    setPhase({ kind: "idle" });
  };

  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    choose(event.dataTransfer.files?.[0]);
  };

  const submit = async () => {
    if (!file || !check?.ok || uploading) return;
    const controller = new AbortController();
    abortRef.current = controller;
    const startedAt = Date.now();
    setNow(startedAt);
    setPhase({ kind: "uploading", startedAt });
    try {
      const document = await uploadSbomDocument({ projectId, assetId: assetId || null, file, fileName: file.name, signal: controller.signal });
      setPhase({ kind: "done", document });
      onStored();
    } catch (error) {
      if (controller.signal.aborted) {
        setPhase({ kind: "error", failure: { kind: "other", message: "The upload was cancelled. The server may still finish an import that had already started." } });
        return;
      }
      const failure = describeUploadError(error);
      setPhase({ kind: "error", failure });
      if (failure.kind === "failed_import") onStored();     // the failed attempt is recorded server-side
    } finally {
      abortRef.current = null;
    }
  };

  const elapsed = uploading ? Math.max(0, Math.round((now - phase.startedAt) / 1000)) : 0;
  const assetOptions = (assets.data ?? []).map((a) => ({ value: a.id, label: `${a.name} (${a.target})` }));

  const footer = phase.kind === "done" ? (
    <div className="flex justify-end gap-2">
      <Button variant="ghost" onClick={reset}>Upload another</Button>
      <Button variant="primary" onClick={() => { const id = phase.document.id; reset(); onClose(); onOpenDocument(id); }}>Open document</Button>
    </div>
  ) : (
    <div className="flex justify-end gap-2">
      {uploading
        ? <Button variant="ghost" onClick={() => abortRef.current?.abort()}>Cancel upload</Button>
        : <Button variant="ghost" onClick={close}>Close</Button>}
      <Button variant="primary" onClick={submit} disabled={!file || !check?.ok || uploading}
              icon={uploading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <UploadCloud className="h-4 w-4" aria-hidden="true" />}>
        {uploading ? "Importing…" : "Upload and import"}
      </Button>
    </div>
  );

  return (
    <Drawer open={open} onClose={close} closeDisabled={uploading} title="Upload SBOM" size="lg" footer={footer}
            description={`Import a CycloneDX (JSON, XML) or SPDX (JSON, Tag-Value) document into ${projectName}.`}>
      <div className="space-y-5">
        <div
          role="button" tabIndex={0} aria-label="Choose an SBOM file, or drop one here"
          onClick={() => !uploading && inputRef.current?.click()}
          onKeyDown={(e) => { if ((e.key === "Enter" || e.key === " ") && !uploading) { e.preventDefault(); inputRef.current?.click(); } }}
          onDragOver={(e) => { e.preventDefault(); if (!uploading) setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          className={`flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors
                      ${dragging ? "border-primary bg-primary/10" : "border-border hover:border-primary/60 hover:bg-surface-raised/40"}
                      ${uploading ? "cursor-not-allowed opacity-60" : ""}`}
        >
          <FileUp className="h-8 w-8 text-primary" aria-hidden="true" />
          <p className="text-sm font-medium text-text-main">{file ? "Choose a different file" : "Drop an SBOM file here, or click to choose"}</p>
          <p className="text-xs text-text-muted">
            CycloneDX 1.4–1.6 (JSON, XML) or SPDX 2.2–2.3 (JSON, Tag-Value). Default limit {formatBytes(SBOM_DEFAULT_MAX_BYTES)},
            never more than {formatBytes(SBOM_ABSOLUTE_MAX_BYTES)}. The format is detected from the content, not the file name.
            Not supported: SPDX YAML, SPDX RDF/XML, SPDX 3 and CycloneDX 1.3 or earlier.
          </p>
          <input ref={inputRef} type="file" className="sr-only" data-testid="sbom-file-input"
                 accept=".json,.xml,.spdx,.txt,application/json,application/xml,text/plain"
                 onChange={(e) => { choose(e.target.files?.[0]); e.target.value = ""; }} />
        </div>

        {file && (
          <div className="flex items-start justify-between gap-3 rounded-lg border border-border bg-surface-raised/40 px-4 py-3">
            <div className="min-w-0">
              <p className="truncate text-sm font-medium text-text-main" data-testid="sbom-selected-file">{file.name}</p>
              <p className="text-xs text-text-muted">{formatBytes(file.size)}</p>
            </div>
            {!uploading && <Button size="sm" variant="ghost" onClick={() => setFile(null)}>Remove</Button>}
          </div>
        )}
        {check?.message && (
          <p role={check.level === "error" ? "alert" : "status"}
             className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-xs ${check.level === "error"
               ? "border-critical/30 bg-critical/10 text-critical-fg" : "border-warning/30 bg-warning/10 text-warning-fg"}`}>
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />{check.message}
          </p>
        )}

        <FormField label="Asset (optional)" hint="Associate the SBOM with one asset of this project.">
          {(field) => (
            <Select {...field} value={assetId} onChange={setAssetId} placeholder={assets.state.kind === "loading" ? "Loading assets…" : "No asset"}
                    options={assetOptions} disabled={uploading} />
          )}
        </FormField>

        {uploading && (
          <div role="status" aria-live="polite" className="space-y-2 rounded-lg border border-primary/30 bg-primary/10 px-4 py-3">
            <p className="text-sm text-text-main">Uploading and importing… {elapsed}s</p>
            <div className="h-1.5 overflow-hidden rounded-full bg-surface-raised">
              <div className="h-full w-1/3 animate-pulse rounded-full bg-primary" />
            </div>
            <p className="text-xs text-text-muted">The server parses and stores the document in one step; large SBOMs can take a minute.</p>
          </div>
        )}

        {phase.kind === "done" && (
          <div role="status" className="space-y-3 rounded-lg border border-success/30 bg-success/10 px-4 py-3" data-testid="sbom-upload-success">
            <p className="flex items-center gap-2 text-sm font-medium text-success-fg">
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" />Imported {phase.document.document_name ?? phase.document.file_name}
            </p>
            <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
              <ImportStatusBadge document={phase.document} />
              <span>{formatLabel(phase.document.original_format, phase.document.serialization)} {phase.document.specification_version}</span>
              <span>· {phase.document.component_count} components · {phase.document.dependency_count} dependencies</span>
            </div>
            <IssueList title="Warnings" issues={phase.document.validation_warnings} tone="warning" />
          </div>
        )}

        {phase.kind === "error" && (
          <div role="alert" className="space-y-3 rounded-lg border border-critical/30 bg-critical/10 px-4 py-3" data-testid="sbom-upload-error">
            <p className="flex items-center gap-2 text-sm font-medium text-critical-fg">
              <XCircle className="h-4 w-4" aria-hidden="true" />
              {phase.failure.kind === "duplicate" ? "Already imported" : phase.failure.kind === "failed_import" ? "Import failed" : "Upload refused"}
            </p>
            <p className="text-xs text-text-muted">{phase.failure.message}</p>
            {phase.failure.kind === "failed_import" && (
              <>
                <p className="text-xs text-text-muted">
                  {phase.failure.detectedFormat ? <>Detected {formatLabel(phase.failure.detectedFormat, null)} {phase.failure.specificationVersion ?? ""}. </> : null}
                  The attempt was recorded (status failed) without keeping the file.
                </p>
                <IssueList title="Errors" issues={phase.failure.errors} tone="critical" />
                <IssueList title="Warnings" issues={phase.failure.warnings} tone="warning" />
              </>
            )}
            {phase.failure.kind === "duplicate" && phase.failure.existingDocumentId && (
              <Button size="sm" variant="ghost" onClick={() => { const id = (phase.failure as { existingDocumentId: string }).existingDocumentId; reset(); onClose(); onOpenDocument(id); }}>
                Open the existing document
              </Button>
            )}
          </div>
        )}
      </div>
    </Drawer>
  );
}
