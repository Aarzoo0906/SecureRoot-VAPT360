/**
 * Dependencies and Dependents of a component version (checkpoint 5C.5).
 *
 * Data: GET /api/v1/sbom/components/{identity_key}/relationships
 *   ?project_id=&direction=dependencies|dependents&limit=&offset=
 * (services/sbomInventory.ts, listSbomComponentRelationships). One row per
 * (relationship type, related component) across the project's active SBOM
 * documents; the server pages them (RELATIONSHIP_PAGE_SIZE per request).
 *
 * - Data comes from hooks/useComponentRelationships.ts (when it loads, how
 *   it pages, how outdated answers are ignored).
 * - An unresolved end keeps the raw reference the server returned; no name,
 *   version or link is invented for it.
 * - Errors show curated messages by status; the server's own text is not
 *   shown. Viewers keep the app-wide access states.
 */
import { AlertTriangle, ArrowRight } from "lucide-react";
import { useAuth } from "../../hooks/useAuth";
import type { ComponentRelationships } from "../../hooks/useComponentRelationships";
import { ApiError } from "../../services/api";
import type { RelationshipDirection, SbomInventoryRelationship } from "../../services/sbomInventory";
import { accessErrorView } from "../../utils/permissions";
import { relationshipLabel } from "../../utils/sbom";
import {
  componentTypeLabel, isIdentityKey, isResolvedRelationship, relatedComponentLabel, relationshipErrorView,
  relationshipResolutionLabel, versionLabel,
} from "../../utils/sbomInventory";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { Pagination } from "../ui/Pagination";
import { AccessErrorState, EmptyState, ErrorState, LoadingState } from "../ui/States";
import { Table, type Column } from "../ui/Table";

const COPY: Record<RelationshipDirection, { intro: string; noun: string; empty: string; loading: string }> = {
  dependencies: {
    intro: "Relationships in which this component version is the source, usually what it depends on, across the project's active SBOM documents. "
      + "One row per relationship type and related component; the type is shown as the SBOM states it.",
    noun: "dependencies", empty: "No active SBOM document of this project states a relationship from this component version.",
    loading: "Loading dependencies…",
  },
  dependents: {
    intro: "Relationships in which this component version is the target, usually the components that depend on it, across the project's active SBOM "
      + "documents. One row per relationship type and related component; the type is shown as the SBOM states it.",
    noun: "dependents", empty: "No active SBOM document of this project states a relationship to this component version.",
    loading: "Loading dependents…",
  },
};

const dash = <span className="text-text-muted">—</span>;

export function RelationshipsPanel({ direction, relationships, onOpenComponent }: {
  direction: RelationshipDirection; relationships: ComponentRelationships; onOpenComponent: (identityKey: string) => void;
}) {
  const { user } = useAuth();
  const { resource, shown, busy, setOffset } = relationships;
  const copy = COPY[direction];
  const title = direction === "dependencies" ? "Dependencies" : "Dependents";

  let body;
  if (!shown) {
    if (resource.state.kind === "error") {
      const status = resource.state.error instanceof ApiError ? resource.state.error.status : null;
      const view = relationshipErrorView(status, direction);
      body = accessErrorView(status, user?.role) ? <AccessErrorState error={resource.state.error} />
        : view.kind === "failed" ? <ErrorState title={view.title} message={view.message} onRetry={resource.reload} />
        : <EmptyState title={view.title}>{view.message}</EmptyState>;
    } else {
      body = <LoadingState>{copy.loading}</LoadingState>;
    }
  } else if (shown.total === 0) {
    body = <EmptyState title={`No ${copy.noun}`}>{copy.empty}</EmptyState>;
  } else if (shown.items.length === 0) {
    body = (
      <EmptyState title={`No ${copy.noun} on this page`} action={<Button size="sm" variant="primary" onClick={() => setOffset(0)}>Go to the first page</Button>}>
        This page is past the end of the {copy.noun}.
      </EmptyState>
    );
  } else {
    body = (
      <div className={busy ? "opacity-60 transition-opacity" : undefined}>
        <Table rows={shown.items} rowKey={rowKey} columns={columns(onOpenComponent)} caption={`Component ${copy.noun}`} />
        <Pagination total={shown.total} limit={shown.limit} offset={shown.offset} onOffsetChange={setOffset} noun={copy.noun} />
      </div>
    );
  }
  return (
    <Card className="overflow-hidden">
      <div className="px-5 pt-4 pb-2">
        <h3 className="text-sm font-semibold text-text-main">{title}</h3>
        <p className="text-xs text-text-muted">{copy.intro}</p>
      </div>
      <div aria-busy={busy}>{body}</div>
    </Card>
  );
}

const rowKey = (r: SbomInventoryRelationship) => `${r.relationship_type}\u0000${r.related_identity_key ?? `ref:${r.related_reference}`}`;

/** Resolved and openable: only a well-formed identity key gets a link. */
const openable = (r: SbomInventoryRelationship): r is SbomInventoryRelationship & { related_identity_key: string } =>
  isResolvedRelationship(r) && isIdentityKey(r.related_identity_key ?? "");

function columns(onOpenComponent: (identityKey: string) => void): Column<SbomInventoryRelationship>[] {
  return [
    { key: "related", header: "Related component", className: "max-w-xs", render: (r) => isResolvedRelationship(r) ? (
      <div className="min-w-0">
        <p className="font-medium text-text-main break-words">{r.related_name ?? r.related_reference}</p>
        {r.related_group_name && <p className="text-xs text-text-muted break-words">{r.related_group_name}</p>}
      </div>
    ) : (
      <div className="min-w-0">
        <p className="font-mono text-[11px] text-text-main break-all" data-testid="unresolved-reference">{r.related_reference}</p>
        <p className="text-xs text-text-muted">Not a component of its SBOM document</p>
      </div>
    ) },
    { key: "version", header: "Version", hideBelow: "sm", render: (r) => (isResolvedRelationship(r) ? versionLabel(r.related_version) : dash) },
    { key: "type", header: "Type", hideBelow: "md", render: (r) => (r.related_component_type ? componentTypeLabel(r.related_component_type) : dash) },
    { key: "purl", header: "Package URL", hideBelow: "lg", className: "max-w-xs",
      render: (r) => (r.related_purl ? <span className="font-mono text-[11px] break-all">{r.related_purl}</span> : dash) },
    { key: "relationship", header: "Relationship", render: (r) => <span className="text-text-main">{relationshipLabel(r.relationship_type)}</span> },
    { key: "resolution", header: "Resolution", render: (r) => (
      <span className="inline-flex items-center gap-1 text-xs">
        {!isResolvedRelationship(r) && <AlertTriangle className="h-3.5 w-3.5 text-warning-fg" aria-hidden="true" />}
        <span className={isResolvedRelationship(r) ? "text-text-main" : "text-warning-fg"}>{relationshipResolutionLabel(r.resolution)}</span>
      </span>
    ) },
    { key: "documents", header: "Documents", align: "right", hideBelow: "sm", render: (r) => r.document_count },
    { key: "open", header: <span className="sr-only">Open</span>, align: "right", render: (r) => (openable(r) ? (
      <Button size="sm" variant="ghost" onClick={() => onOpenComponent(r.related_identity_key)}
              aria-label={`Open component ${relatedComponentLabel(r)}`} icon={<ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}>
        <span className="hidden sm:inline">Open</span>
      </Button>
    ) : null) },
  ];
}
