/**
 * One page of a component's Dependencies or Dependents (checkpoint 5C.5),
 * for components/sbom/SbomComponentRelationships.tsx.
 *
 * - Loads only for a relationship direction (another tab passes null), a
 *   selected project, a well-formed identity key and `enabled` (the detail
 *   passes "this component's detail is shown"), so an unknown component or an
 *   invalid key never triggers a relationship request.
 * - The resource key includes the project, the component, the direction and
 *   the offset: outdated requests are aborted and late answers ignored. The
 *   page goes back to the first one when any of the first three changes.
 * - While the next page of the SAME scope loads, the previous page stays
 *   available as `shown` (dimmed by the panel); another scope never shows it.
 */
import { useState } from "react";
import { listSbomComponentRelationships, type RelationshipDirection, type SbomInventoryRelationshipPage } from "../services/sbomInventory";
import { isIdentityKey, RELATIONSHIP_PAGE_SIZE } from "../utils/sbomInventory";
import { useResource, type Resource } from "./useResource";

export interface ComponentRelationships {
  resource: Resource<SbomInventoryRelationshipPage>;
  /** The page to show: the current one, or the previous page of the same scope while the next one loads. */
  shown: SbomInventoryRelationshipPage | null;
  busy: boolean;
  setOffset: (offset: number) => void;
}

export function useComponentRelationships(projectId: string | null, identityKey: string, direction: RelationshipDirection | null,
                                          enabled: boolean): ComponentRelationships {
  const scope = `${projectId ?? ""}:${identityKey}:${direction ?? ""}`;
  // Back to the first page for another project, component or direction.
  const [offset, setOffset] = useState(0);
  const [offsetScope, setOffsetScope] = useState(scope);
  if (offsetScope !== scope) {
    setOffsetScope(scope);
    setOffset(0);
  }
  const resource = useResource(
    `sbom-relationships:${scope}:${offset}`,
    (signal) => listSbomComponentRelationships(identityKey, { projectId: projectId ?? "", direction: direction ?? "dependencies",
                                                              limit: RELATIONSHIP_PAGE_SIZE, offset }, signal),
    { enabled: enabled && direction !== null && projectId !== null && isIdentityKey(identityKey), keepPreviousOnReload: true },
  );
  const [last, setLast] = useState<{ scope: string; data: SbomInventoryRelationshipPage } | null>(null);
  if (resource.state.kind === "ready" && last?.data !== resource.state.data) setLast({ scope, data: resource.state.data });
  const loading = resource.state.kind === "loading";
  const shown = resource.state.kind === "ready" ? resource.state.data : loading && last?.scope === scope ? last.data : null;
  return { resource, shown, busy: (loading && shown !== null) || resource.refreshing, setOffset };
}
