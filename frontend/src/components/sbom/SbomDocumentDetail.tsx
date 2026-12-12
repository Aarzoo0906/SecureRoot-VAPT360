/**
 * One SBOM document (GET /api/v1/sbom/documents/{id}): tabs Overview,
 * Components, Dependencies, Validation, Provenance. Shows only what the API
 * returns; the original bytes are never part of the response and are only
 * available through Download.
 */
import { ArrowLeft } from "lucide-react";
import type { ReactNode } from "react";
import { useAssetNames } from "../../hooks/useAssetNames";
import { useResource } from "../../hooks/useResource";
import { getSbomDocument, type SbomDocumentDetail as Detail, type SbomIssue } from "../../services/sbom";
import { DETAIL_TABS, documentTitle, formatBytes, formatLabel, type DetailTab } from "../../utils/sbom";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { ErrorState, LoadingState } from "../ui/States";
import { DownloadSbomButton } from "./SbomCommon";
import { ImportStatusBadge } from "./SbomBadges";
import { ComponentsTable, DependenciesTable } from "./SbomTables";

const TAB_LABELS: Record<DetailTab, string> = {
  overview: "Overview", components: "Components", dependencies: "Dependencies", validation: "Validation", provenance: "Provenance",
};

const when = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : "—");

function Field({ label, children, mono = false }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs uppercase tracking-wide text-text-muted">{label}</dt>
      <dd className={`mt-1 text-sm text-text-main ${mono ? "break-all font-mono text-xs" : ""}`}>{children ?? "—"}</dd>
    </div>
  );
}

function Issues({ issues, empty }: { issues: SbomIssue[]; empty: string }) {
  if (!issues.length) return <p className="text-sm text-text-muted">{empty}</p>;
  return (
    <ul className="divide-y divide-border rounded-lg border border-border">
      {issues.map((issue, i) => (
        <li key={`${issue.code}-${i}`} className="flex flex-col gap-1 px-4 py-2.5 text-sm md:flex-row md:gap-4">
          <code className="shrink-0 text-xs text-text-main md:w-56">{issue.code}</code>
          <span className="text-text-muted">{issue.message}</span>
          {issue.path && <span className="font-mono text-[11px] text-text-muted/80 md:ml-auto">{issue.path}</span>}
        </li>
      ))}
    </ul>
  );
}

function ProvenanceValue({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") return <>—</>;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return <>{String(value)}</>;
  return <pre className="max-h-64 overflow-auto rounded bg-surface-raised/60 p-2 font-mono text-[11px] text-text-muted">{JSON.stringify(value, null, 2)}</pre>;
}

interface Props {
  documentId: string;
  tab: DetailTab;
  projectName: string | null;
  projectId: string | null;
  onTab: (tab: DetailTab) => void;
  onBack: () => void;
}

export function SbomDocumentDetail({ documentId, tab, projectName, projectId, onTab, onBack }: Props) {
  const doc = useResource(`sbom-document:${documentId}`, (signal) => getSbomDocument(documentId, signal));
  const assetNames = useAssetNames(doc.data?.project_id ?? null);

  if (doc.state.kind === "loading") return <Card><LoadingState>Loading SBOM document…</LoadingState></Card>;
  if (doc.state.kind === "error") {
    return (
      <div className="space-y-3">
        <Button size="sm" variant="ghost" onClick={onBack} icon={<ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />}>All documents</Button>
        <Card><ErrorState title="SBOM document unavailable" message={doc.state.message} onRetry={doc.reload} /></Card>
      </div>
    );
  }
  const d: Detail = doc.state.data;
  const project = d.project_id === projectId && projectName ? projectName : d.project_id;

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
        <div className="min-w-0">
          <Button size="sm" variant="ghost" onClick={onBack} icon={<ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />}>All documents</Button>
          <h2 className="mt-2 truncate text-2xl font-semibold tracking-tight text-text-main">{documentTitle(d)}</h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-sm text-text-muted">
            <ImportStatusBadge document={d} />
            <span>{formatLabel(d.original_format, d.serialization)} {d.specification_version ?? ""}</span>
            <span>· {d.component_count} components · {d.dependency_count} dependencies</span>
          </div>
        </div>
        <DownloadSbomButton document={d} size="md" />
      </div>

      <div role="tablist" aria-label="SBOM document sections" className="flex flex-wrap gap-1 border-b border-border">
        {DETAIL_TABS.map((t) => (
          <button key={t} role="tab" type="button" aria-selected={tab === t} onClick={() => onTab(t)}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === t ? "border-primary text-text-main" : "border-transparent text-text-muted hover:text-text-main"}`}>
            {TAB_LABELS[t]}
            {t === "validation" && d.validation_warnings.length + d.validation_errors.length > 0 && (
              <span className="ml-1.5 rounded-full bg-warning/20 px-1.5 text-[11px] text-warning-fg">{d.validation_warnings.length + d.validation_errors.length}</span>
            )}
          </button>
        ))}
      </div>

      <Card className="overflow-hidden">
        {tab === "overview" && (
          <dl className="grid gap-5 p-5 md:grid-cols-2 xl:grid-cols-3">
            <Field label="Document name">{d.document_name ?? "—"}</Field>
            <Field label="File name">{d.file_name}</Field>
            <Field label="Format">{formatLabel(d.original_format, d.serialization)}</Field>
            <Field label="Specification version">{d.specification_version ?? "—"}</Field>
            <Field label="Import status"><ImportStatusBadge document={d} /></Field>
            <Field label="File size">{formatBytes(d.file_size)}</Field>
            <Field label="SHA-256" mono>{d.document_sha256}</Field>
            <Field label="Project">{project}</Field>
            <Field label="Asset">{d.asset_id ? assetNames.get(d.asset_id) ?? d.asset_id : "—"}</Field>
            <Field label="Uploaded">{when(d.imported_at)}</Field>
            <Field label="Imported by (user ID)" mono>{d.imported_by_id ?? "—"}</Field>
            <Field label="Created in the document">{when(d.source_created_at)}</Field>
          </dl>
        )}
        {tab === "components" && (d.import_status === "completed"
          ? <ComponentsTable documentId={d.id} />
          : <p className="p-5 text-sm text-text-muted">Failed imports store no components.</p>)}
        {tab === "dependencies" && (d.import_status === "completed"
          ? <DependenciesTable documentId={d.id} />
          : <p className="p-5 text-sm text-text-muted">Failed imports store no relationships.</p>)}
        {tab === "validation" && (
          <div className="space-y-5 p-5">
            <dl className="grid gap-5 md:grid-cols-3">
              <Field label="Validation status">{d.validation_status.replace(/_/g, " ")}</Field>
              <Field label="Errors">{d.validation_errors.length}</Field>
              <Field label="Warnings">{d.validation_warnings.length}</Field>
            </dl>
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-text-main">Errors</h3>
              <Issues issues={d.validation_errors} empty="No errors." />
            </div>
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-text-main">Warnings</h3>
              <Issues issues={d.validation_warnings} empty="No warnings." />
            </div>
          </div>
        )}
        {tab === "provenance" && (
          <div className="space-y-5 p-5">
            <dl className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
              <Field label="Original format">{d.original_format ?? "—"}</Field>
              <Field label="Serialization">{d.serialization ?? "—"}</Field>
              <Field label="Specification version">{d.specification_version ?? "—"}</Field>
              <Field label="Serial number (CycloneDX)" mono>{d.document_serial_number ?? "—"}</Field>
              <Field label="Document version (CycloneDX)">{d.document_version ?? "—"}</Field>
              <Field label="Namespace (SPDX)" mono>{d.document_namespace ?? "—"}</Field>
              <Field label="Declared media type">{d.media_type ?? "—"}</Field>
              <Field label="Uploaded">{when(d.imported_at)}</Field>
              <Field label="Record updated">{when(d.updated_at)}</Field>
            </dl>
            <div>
              <h3 className="text-sm font-semibold text-text-main">Document metadata</h3>
              {Object.keys(d.provenance).length === 0
                ? <p className="mt-2 text-sm text-text-muted">No provenance metadata was recorded.</p>
                : (
                  <dl className="mt-2 divide-y divide-border rounded-lg border border-border">
                    {Object.entries(d.provenance).map(([key, value]) => (
                      <div key={key} className="grid gap-1 px-4 py-2.5 md:grid-cols-[14rem_1fr]">
                        <dt className="text-xs text-text-muted">{key.replace(/_/g, " ")}</dt>
                        <dd className="min-w-0 text-sm text-text-main"><ProvenanceValue value={value} /></dd>
                      </div>
                    ))}
                  </dl>
                )}
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
