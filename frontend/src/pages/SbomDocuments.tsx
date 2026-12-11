/**
 * SBOM Documents of the selected project: list (server pagination and
 * status / asset filters), document detail (`#/sbom-documents/<id>/<tab>`),
 * upload and download. No archive or delete: the backend has no such
 * endpoints yet.
 *
 * Search: the list endpoint has no text search, so while a search term is
 * entered the page loads the 200 most recent documents (the endpoint's
 * maximum) for the current filters and filters them in the browser; the UI
 * says so when the project has more.
 */
import { RefreshCw, Search, UploadCloud } from "lucide-react";
import { useState } from "react";
import { ImportStatusBadge } from "../components/sbom/SbomBadges";
import { DownloadSbomButton, SbomPageHeader, SbomProjectRequired } from "../components/sbom/SbomCommon";
import { SbomDocumentDetail } from "../components/sbom/SbomDocumentDetail";
import { SbomUploadDrawer } from "../components/sbom/SbomUploadDrawer";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { FormField, Input, Select } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table, type Column } from "../components/ui/Table";
import { useAssetNames } from "../hooks/useAssetNames";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { listSbomDocuments, type SbomDocumentSummary, type SbomImportStatus } from "../services/sbom";
import { canInProject } from "../utils/permissions";
import { detailTab, documentMatches, documentTitle, formatLabel, IMPORT_STATUS_FILTERS, SBOM_MAX_PAGE, type DetailTab } from "../utils/sbom";

const PAGE = 25;

interface Props {
  selectedId: string | null;
  section?: string;
  onOpen: (id: string | null, tab?: DetailTab) => void;
  onOpenProjects: () => void;
}

export function SbomDocumentsPage({ selectedId, section, onOpen, onOpenProjects }: Props) {
  const { projectId, project } = useProject();
  const { user } = useAuth();
  const canUpload = canInProject(user?.role, "uploadArtifacts", project);
  const assetNames = useAssetNames(projectId);
  const [status, setStatus] = useState<SbomImportStatus | "">("");
  const [assetId, setAssetId] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [uploadOpen, setUploadOpen] = useState(false);
  const searching = search.trim().length > 0;
  const limit = searching ? SBOM_MAX_PAGE : PAGE;
  const pageOffset = searching ? 0 : offset;
  const docs = useResource(
    `sbom-documents:${projectId ?? ""}:${status}:${assetId}:${limit}:${pageOffset}`,
    (signal) => listSbomDocuments({ projectId: projectId ?? "", importStatus: status || null, assetId: assetId || null, limit, offset: pageOffset }, signal),
    { enabled: projectId !== null && !selectedId, keepPreviousOnReload: true },
  );

  if (selectedId) {
    return <SbomDocumentDetail documentId={selectedId} tab={detailTab(section)} projectId={projectId} projectName={project?.name ?? null}
                               onTab={(tab) => onOpen(selectedId, tab)} onBack={() => onOpen(null)} />;
  }

  const header = (
    <SbomPageHeader
      title="SBOM Documents"
      description={project ? <>Imported and failed SBOM uploads of <span className="text-text-main">{project.name}</span>.</>
                           : "SBOM documents of one project. Choose a project in the switcher above."}
      actions={projectId && (
        <>
          <Button size="sm" variant="ghost" onClick={docs.reload}
                  icon={<RefreshCw className={`h-3.5 w-3.5 ${docs.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canUpload && project && <Button size="sm" variant="primary" onClick={() => setUploadOpen(true)}
                                           icon={<UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />}>Upload SBOM</Button>}
        </>
      )}
    />
  );
  if (!projectId) return <div className="space-y-4">{header}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;

  const columns: Column<SbomDocumentSummary>[] = [
    { key: "name", header: "Document", render: (d) => (
      <div className="min-w-0">
        <p className="truncate font-medium text-text-main">{documentTitle(d)}</p>
        {d.document_name && d.document_name !== d.file_name && <p className="truncate text-xs text-text-muted">{d.file_name}</p>}
      </div>
    ), className: "max-w-xs" },
    { key: "project", header: "Project", render: () => project?.name ?? "—", hideBelow: "xl" },
    { key: "asset", header: "Asset", render: (d) => (d.asset_id ? assetNames.get(d.asset_id) ?? "Asset" : <span className="text-text-muted">—</span>), hideBelow: "lg" },
    { key: "format", header: "Format", render: (d) => formatLabel(d.original_format, d.serialization), hideBelow: "md" },
    { key: "version", header: "Spec", render: (d) => d.specification_version ?? "—", hideBelow: "md" },
    { key: "status", header: "Status", render: (d) => <ImportStatusBadge document={d} /> },
    { key: "components", header: "Components", align: "right", render: (d) => (d.import_status === "completed" ? d.component_count : "—") },
    { key: "uploaded", header: "Uploaded", render: (d) => new Date(d.imported_at).toLocaleString(), hideBelow: "lg" },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (d) => (
      <div className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
        <Button size="sm" variant="ghost" onClick={() => onOpen(d.id)}>View</Button>
        <DownloadSbomButton document={d} />
      </div>
    ) },
  ];

  const assetOptions = [...assetNames.entries()].map(([value, label]) => ({ value, label }));
  return (
    <div className="space-y-4">
      {header}
      <Card className="overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-border px-5 py-3 lg:flex-row lg:items-end">
          <FormField label="Search" className="lg:w-80">
            {(field) => (
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-text-muted" aria-hidden="true" />
                <Input {...field} placeholder="Name, file name or SHA-256" value={search} className="pl-8"
                       onChange={(e) => { setSearch(e.target.value); setOffset(0); }} />
              </div>
            )}
          </FormField>
          <FormField label="Import status">
            {(field) => <Select {...field} value={status} options={IMPORT_STATUS_FILTERS.filter((o) => o.value)} placeholder="All statuses"
                                onChange={(v) => { setStatus(v as SbomImportStatus | ""); setOffset(0); }} className="w-auto" />}
          </FormField>
          <FormField label="Asset">
            {(field) => <Select {...field} value={assetId} options={assetOptions} placeholder="All assets"
                                onChange={(v) => { setAssetId(v); setOffset(0); }} className="w-auto" />}
          </FormField>
        </div>
        <ResourceState state={docs.state} onRetry={docs.reload} isEmpty={(p) => p.total === 0}
                       empty={<EmptyState title={status || assetId ? "No documents match these filters" : "No SBOM documents yet"}
                                          action={canUpload && !status && !assetId && <Button size="sm" variant="primary" onClick={() => setUploadOpen(true)}>Upload SBOM</Button>}>
                         {status || assetId ? "Clear a filter to see more documents." : "Upload a CycloneDX or SPDX document to get started."}
                       </EmptyState>}>
          {(page) => {
            const rows = searching ? page.items.filter((d) => documentMatches(d, search)) : page.items;
            return (
              <>
                {searching && (
                  <p className="px-5 pt-3 text-xs text-text-muted" data-testid="sbom-search-scope">
                    {rows.length} matching {rows.length === 1 ? "document" : "documents"}
                    {page.total > page.items.length ? ` among the ${page.items.length} most recent of ${page.total}.` : "."}
                  </p>
                )}
                {rows.length
                  ? <Table rows={rows} rowKey={(d) => d.id} columns={columns} onRowClick={(d) => onOpen(d.id)} caption="SBOM documents" />
                  : <EmptyState compact title="No matching documents">Try a different search term.</EmptyState>}
                {!searching && <Pagination total={page.total} limit={page.limit} offset={page.offset} onOffsetChange={setOffset} noun="documents" />}
              </>
            );
          }}
        </ResourceState>
      </Card>
      {project && <SbomUploadDrawer open={uploadOpen} projectId={project.id} projectName={project.name} onClose={() => setUploadOpen(false)}
                                    onStored={docs.reload} onOpenDocument={(id) => onOpen(id)} />}
    </div>
  );
}
