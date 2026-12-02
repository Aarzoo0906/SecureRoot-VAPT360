/** Shared pieces of the SBOM pages: header, project requirement, document picker, download. */
import { Download, FolderKanban } from "lucide-react";
import { useState, type ReactNode } from "react";
import { useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { errorMessage } from "../../hooks/useResource";
import { downloadSbomDocument, listSbomDocuments, type SbomDocumentSummary } from "../../services/sbom";
import { saveBlob } from "../../utils/download";
import { documentTitle, formatLabel, SBOM_MAX_PAGE } from "../../utils/sbom";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { FormField, Select } from "../ui/FormField";
import { EmptyState } from "../ui/States";

export function SbomPageHeader({ title, description, actions }: { title: string; description: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-text-main">{title}</h2>
        <p className="mt-1 text-sm text-text-muted">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function SbomProjectRequired({ onOpenProjects }: { onOpenProjects: () => void }) {
  return (
    <Card>
      <EmptyState icon={<FolderKanban className="h-6 w-6" aria-hidden="true" />} title="No project selected"
                  action={<Button size="sm" variant="primary" onClick={onOpenProjects}>Go to Projects</Button>}>
        SBOM documents belong to a project. Pick one in the project switcher in the top bar.
      </EmptyState>
    </Card>
  );
}

/** Choose one completed document of the project (components and dependencies are listed per document). */
export function SbomDocumentPicker({ projectId, value, onChange }: { projectId: string; value: string | null; onChange: (id: string | null) => void }) {
  const docs = useResource(`sbom-picker:${projectId}`, (signal) =>
    listSbomDocuments({ projectId, importStatus: "completed", limit: SBOM_MAX_PAGE }, signal));
  const items: SbomDocumentSummary[] = docs.data?.items ?? [];
  const options = items.map((d) => ({
    value: d.id, label: `${documentTitle(d)} — ${formatLabel(d.original_format, d.serialization)} ${d.specification_version ?? ""} (${d.component_count} components)`,
  }));
  if (value && !items.some((d) => d.id === value) && docs.state.kind === "ready") options.unshift({ value, label: "Selected document" });
  return (
    <FormField label="SBOM document" hint={docs.data && docs.data.total > items.length ? `Showing the ${items.length} most recent imported documents.` : undefined}>
      {(field) => (
        <Select {...field} value={value ?? ""} onChange={(v) => onChange(v || null)} options={options}
                placeholder={docs.state.kind === "loading" ? "Loading documents…" : items.length ? "Choose a document" : "No imported documents"}
                className="md:min-w-[28rem]" />
      )}
    </FormField>
  );
}

export function DownloadSbomButton({ document, size = "sm" }: { document: Pick<SbomDocumentSummary, "id" | "file_name" | "import_status">; size?: "sm" | "md" }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  if (document.import_status !== "completed") return null;          // failed imports keep no file
  const run = async () => {
    setBusy(true);
    try {
      const { blob, filename } = await downloadSbomDocument(document.id, document.file_name);
      saveBlob(blob, filename);
    } catch (error) {
      toast.error("Download failed", errorMessage(error));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Button size={size} variant="ghost" onClick={run} disabled={busy} icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}>
      {busy ? "Downloading…" : "Download"}
    </Button>
  );
}
