/**
 * SBOM Components and SBOM Dependencies pages. Both work in the context of
 * ONE document of the selected project (`#/sbom-components/<documentId>`),
 * because the API lists components and relationships per document; an
 * aggregated project-wide inventory does not exist yet and is not imitated.
 */
import { Info } from "lucide-react";
import { SbomDocumentPicker, SbomPageHeader, SbomProjectRequired } from "../components/sbom/SbomCommon";
import { ComponentsTable, DependenciesTable } from "../components/sbom/SbomTables";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/States";
import { useProject } from "../hooks/useProject";

interface Props {
  kind: "components" | "dependencies";
  documentId: string | null;
  onSelectDocument: (id: string | null) => void;
  onOpenProjects: () => void;
}

const COPY = {
  components: { title: "SBOM Components", description: "Software components listed by one SBOM document." },
  dependencies: { title: "SBOM Dependencies", description: "Relationships between the components of one SBOM document, including unresolved references." },
} as const;

export function SbomInventoryPage({ kind, documentId, onSelectDocument, onOpenProjects }: Props) {
  const { projectId, project } = useProject();
  const header = <SbomPageHeader title={COPY[kind].title} description={COPY[kind].description} />;
  if (!projectId) return <div className="space-y-4">{header}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;
  return (
    <div className="space-y-4">
      {header}
      <Card className="space-y-3 p-5">
        <SbomDocumentPicker projectId={projectId} value={documentId} onChange={onSelectDocument} />
        <p className="flex items-start gap-2 text-xs text-text-muted">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Per-document view of {project?.name ?? "this project"}. A combined inventory across all SBOMs of a project is planned and not available yet.
        </p>
      </Card>
      <Card className="overflow-hidden">
        {documentId
          ? (kind === "components" ? <ComponentsTable documentId={documentId} /> : <DependenciesTable documentId={documentId} />)
          : <EmptyState title="Choose an SBOM document">Pick one of the project's imported documents above.</EmptyState>}
      </Card>
    </div>
  );
}
