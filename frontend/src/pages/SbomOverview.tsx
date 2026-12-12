/**
 * SBOM Overview for the selected project. There is no SBOM statistics
 * endpoint, so every figure comes from GET /api/v1/sbom/documents:
 * totals are exact server counts (`total`, by import_status); the warning
 * count and the format split are computed from the documents actually
 * returned (the most recent 200) and say so when the project has more.
 */
import { AlertTriangle, CheckCircle2, Files, RefreshCw, UploadCloud, XCircle } from "lucide-react";
import { useState, type ReactNode } from "react";
import { LazyFormatBars, LazyStatusDonut } from "../components/sbom/LazySbomCharts";
import { ImportStatusBadge } from "../components/sbom/SbomBadges";
import { SbomPageHeader, SbomProjectRequired } from "../components/sbom/SbomCommon";
import { SbomUploadDrawer } from "../components/sbom/SbomUploadDrawer";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState } from "../components/ui/States";
import { SkeletonRows } from "../components/ui/Skeleton";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { listSbomDocuments } from "../services/sbom";
import { canInProject } from "../utils/permissions";
import { computeOverview, documentTitle, formatLabel, SBOM_MAX_PAGE } from "../utils/sbom";

interface Props {
  onOpenProjects: () => void;
  onOpenDocuments: () => void;
  onOpenDocument: (id: string) => void;
}

function Kpi({ label, value, icon, note }: { label: string; value: ReactNode; icon: ReactNode; note?: string }) {
  return (
    <Card className="p-5">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium uppercase tracking-wide text-text-muted">{label}</p>
        {icon}
      </div>
      <p className="mt-2 text-3xl font-semibold tabular-nums text-text-main">{value}</p>
      {note && <p className="mt-1 text-[11px] text-text-muted">{note}</p>}
    </Card>
  );
}

export function SbomOverviewPage({ onOpenProjects, onOpenDocuments, onOpenDocument }: Props) {
  const { projectId, project } = useProject();
  const { user } = useAuth();
  const canUpload = canInProject(user?.role, "uploadArtifacts", project);
  const [uploadOpen, setUploadOpen] = useState(false);
  const overview = useResource(`sbom-overview:${projectId ?? ""}`, async (signal) => {
    const id = projectId ?? "";
    const [all, completed, failed, recent] = await Promise.all([
      listSbomDocuments({ projectId: id, limit: 1 }, signal),
      listSbomDocuments({ projectId: id, importStatus: "completed", limit: 1 }, signal),
      listSbomDocuments({ projectId: id, importStatus: "failed", limit: 1 }, signal),
      listSbomDocuments({ projectId: id, limit: SBOM_MAX_PAGE }, signal),
    ]);
    return computeOverview({ total: all.total, completed: completed.total, failed: failed.total, recent: recent.items });
  }, { enabled: projectId !== null, keepPreviousOnReload: true });

  const header = (
    <SbomPageHeader
      title="SBOM Overview"
      description={project ? <>Software Bills of Materials imported into <span className="text-text-main">{project.name}</span>.</>
                           : "Software Bills of Materials of one project. Choose a project in the switcher above."}
      actions={projectId && (
        <>
          <Button size="sm" variant="ghost" onClick={overview.reload}
                  icon={<RefreshCw className={`h-3.5 w-3.5 ${overview.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canUpload && project && <Button size="sm" variant="primary" onClick={() => setUploadOpen(true)}
                                           icon={<UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />}>Upload SBOM</Button>}
        </>
      )}
    />
  );

  if (!projectId) return <div className="space-y-4">{header}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;

  const state = overview.state;
  return (
    <div className="space-y-4">
      {header}
      {state.kind === "loading" && <Card><SkeletonRows rows={4} label="Loading SBOM overview" /></Card>}
      {state.kind === "error" && <Card><ErrorState title="SBOM overview unavailable" message={state.message} onRetry={overview.reload} /></Card>}
      {state.kind === "ready" && state.data.total === 0 && (
        <Card>
          <EmptyState icon={<Files className="h-6 w-6" aria-hidden="true" />} title="No SBOM documents yet"
                      action={canUpload && <Button size="sm" variant="primary" onClick={() => setUploadOpen(true)}>Upload the first SBOM</Button>}>
            Upload a CycloneDX or SPDX document to build this project's software component inventory.
          </EmptyState>
        </Card>
      )}
      {state.kind === "ready" && state.data.total > 0 && (() => {
        const o = state.data;
        const sampleNote = o.exact ? undefined : `Based on the ${o.sample} most recent of ${o.total} documents.`;
        return (
          <>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4" data-testid="sbom-kpis">
              <Kpi label="SBOM documents" value={o.total} icon={<Files className="h-4 w-4 text-primary" aria-hidden="true" />} />
              <Kpi label="Imported" value={o.completed} icon={<CheckCircle2 className="h-4 w-4 text-success-fg" aria-hidden="true" />} />
              <Kpi label="Failed imports" value={o.failed} icon={<XCircle className="h-4 w-4 text-critical-fg" aria-hidden="true" />} />
              <Kpi label="Imported with warnings" value={o.withWarnings} note={sampleNote}
                   icon={<AlertTriangle className="h-4 w-4 text-warning-fg" aria-hidden="true" />} />
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <Card>
                <CardHeader title="Import status" description={o.exact ? "All documents of the project." : "Exact counts; the warnings split is shown when every document is listed."} />
                <div className="h-64 px-3 pb-4"><LazyStatusDonut data={o.statusSlices} /></div>
              </Card>
              <Card>
                <CardHeader title="Formats" description={o.exact ? "Imported documents by format and serialization." : sampleNote} />
                <div className="h-64 px-3 pb-4">
                  {o.formats.length ? <LazyFormatBars data={o.formats} /> : <EmptyState compact title="No imported documents">Only failed imports so far.</EmptyState>}
                </div>
              </Card>
            </div>
            <Card>
              <CardHeader title="Recently imported" action={<Button size="sm" variant="ghost" onClick={onOpenDocuments}>All documents</Button>} />
              <ul className="divide-y divide-border">
                {o.latest.map((d) => (
                  <li key={d.id}>
                    <button type="button" onClick={() => onOpenDocument(d.id)}
                            className="flex w-full flex-col gap-1 px-5 py-3 text-left hover:bg-surface-raised/40 md:flex-row md:items-center md:justify-between">
                      <span className="min-w-0">
                        <span className="block truncate text-sm font-medium text-text-main">{documentTitle(d)}</span>
                        <span className="text-xs text-text-muted">{formatLabel(d.original_format, d.serialization)} {d.specification_version ?? ""}
                          {" · "}{new Date(d.imported_at).toLocaleString()}</span>
                      </span>
                      <span className="flex items-center gap-3 text-xs text-text-muted">
                        {d.import_status === "completed" && <span>{d.component_count} components</span>}
                        <ImportStatusBadge document={d} />
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </Card>
          </>
        );
      })()}
      {project && <SbomUploadDrawer open={uploadOpen} projectId={project.id} projectName={project.name} onClose={() => setUploadOpen(false)}
                                    onStored={overview.reload} onOpenDocument={onOpenDocument} />}
    </div>
  );
}
