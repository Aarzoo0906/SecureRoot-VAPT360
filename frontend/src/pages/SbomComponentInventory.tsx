/**
 * Component Inventory (checkpoint 5C.3): every component version found in
 * the selected project's SBOM documents, one row per version
 * (GET /api/v1/sbom/components; services/sbomInventory.ts).
 *
 * - Filters live in the hash query (`#/sbom-inventory?q=&type=&asset=&document=&sort=&order=&limit=&offset=`),
 *   parsed and validated by utils/sbomInventory.ts; the shell mirrors changes
 *   with history.replaceState. Any change but paging returns to page 1.
 * - Search is debounced (300 ms) and capped at 200 characters; only the
 *   settled value reaches the URL and the API.
 * - Asset and document filters belong to one project: on a project switch
 *   they are left out of the request at once and cleared from the URL; a
 *   stale one (404 "Asset not found" / "SBOM document not found") is dropped
 *   with a notice.
 * - Sorting and paging are server-side; the previous rows stay visible
 *   (dimmed) while the next page loads.
 * - A row opens the component detail (checkpoint 5C.4) at
 *   `#/sbom-inventory/<identity_key>?<these filters>`, so going back restores
 *   the same filters and page.
 */
import { Filter, RefreshCw, Search, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { SbomAssetFilter } from "../components/sbom/SbomAssetFilter";
import { SbomDocumentPicker, SbomPageHeader, SbomProjectRequired } from "../components/sbom/SbomCommon";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { FormField, Input, Select } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { Table, type Column, type SortSpec } from "../components/ui/Table";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { ApiError } from "../services/api";
import { listSbomInventory, type InventoryOrder, type InventorySort, type SbomInventoryItem, type SbomInventoryPage } from "../services/sbomInventory";
import {
  COMPONENT_TYPE_OPTIONS, componentTypeLabel, effectiveOrder, hasActiveInventoryFilters, INVENTORY_MAX_SEARCH_LENGTH,
  INVENTORY_PAGE_SIZES, inventoryListParams, isComponentType, licenseValues, parseInventoryFilters, serialiseInventoryFilters,
  updateInventoryFilters, type InventoryFilters,
} from "../utils/sbomInventory";

interface Props {
  /** Raw hash query (without "?"); validated here. */
  query: string;
  /** Called with the new hash query; the shell mirrors it into the URL. */
  onQueryChange: (query: string) => void;
  onOpenProjects: () => void;
  onOpenDocuments: () => void;
  /** Open one component version (its detail page). */
  onOpenComponent: (identityKey: string) => void;
}

type ColumnKey = "component" | "version" | "type" | "documents" | "occurrences" | "licenses" | "last_seen";
const SORT_COLUMN: Record<InventorySort, ColumnKey> = { name: "component", documents: "documents", occurrences: "occurrences" };
const COLUMN_SORT: Partial<Record<ColumnKey, InventorySort>> = { component: "name", documents: "documents", occurrences: "occurrences" };
const SORT_OPTIONS: ReadonlyArray<{ value: InventorySort; label: string }> = [
  { value: "name", label: "Component name" }, { value: "documents", label: "Document count" }, { value: "occurrences", label: "Occurrence count" },
];
const ORDER_OPTIONS: ReadonlyArray<{ value: InventoryOrder; label: string }> = [{ value: "asc", label: "Ascending" }, { value: "desc", label: "Descending" }];
const PAGE_SIZE_OPTIONS = INVENTORY_PAGE_SIZES.map((n) => ({ value: String(n), label: `${n} per page` }));

/** A filter that names a resource of another project: the backend answers 404 with these messages. */
const STALE_FILTERS: Record<string, { key: "asset" | "document"; notice: string }> = {
  "Asset not found": { key: "asset", notice: "The selected asset is not part of this project, so the asset filter was cleared." },
  "SBOM document not found": { key: "document", notice: "The selected SBOM document is not part of this project, so the document filter was cleared." },
};

const staleFilter = (error: unknown) =>
  error instanceof ApiError && error.status === 404 ? STALE_FILTERS[error.message] ?? null : null;

export function SbomComponentInventoryPage({ query, onQueryChange, onOpenProjects, onOpenDocuments, onOpenComponent }: Props) {
  const { projectId } = useProject();
  const filters = useMemo(() => parseInventoryFilters(query), [query]);
  const filtersRef = useRef(filters);
  useEffect(() => { filtersRef.current = filters; }, [filters]);
  const [notice, setNotice] = useState<string | null>(null);
  const [filtersOpen, setFiltersOpen] = useState(false);

  // The shell passes a new onQueryChange on every render; read it through a ref so `apply` stays stable
  // (an unstable `apply` re-ran the debounced-search effect and could write an outdated search back).
  const onQueryChangeRef = useRef(onQueryChange);
  useEffect(() => { onQueryChangeRef.current = onQueryChange; }, [onQueryChange]);

  /** Apply a change through the validated filter rules; only a real change touches the URL. */
  const apply = useCallback((patch: Partial<InventoryFilters>) => {
    const current = serialiseInventoryFilters(filtersRef.current);
    const next = serialiseInventoryFilters(updateInventoryFilters(filtersRef.current, patch));
    if (next !== current) {
      filtersRef.current = parseInventoryFilters(next);
      onQueryChangeRef.current(next);
    }
  }, []);

  // --- search: the input is local; the settled (debounced) value goes to the URL, URL changes come back.
  const [searchText, setSearchText] = useState(filters.q);
  const [seenQuery, setSeenQuery] = useState(filters.q);
  if (filters.q !== seenQuery) {
    setSeenQuery(filters.q);
    if (searchText.trim() !== filters.q) setSearchText(filters.q);           // changed elsewhere (Clear filters, back)
  }
  const debouncedSearch = useDebouncedValue(searchText);
  useEffect(() => {
    const next = debouncedSearch.trim();
    if (next.length <= INVENTORY_MAX_SEARCH_LENGTH && next !== filtersRef.current.q) apply({ q: next });
  }, [debouncedSearch, apply]);

  // --- project switch: asset and document filters belong to the previous project.
  const [filterProject, setFilterProject] = useState(projectId);
  const [clearPending, setClearPending] = useState(false);
  if (projectId !== filterProject) {
    setFilterProject(projectId);
    setNotice(null);
    if (filterProject !== null && (filters.asset || filters.document)) setClearPending(true);
  }
  if (clearPending && !filters.asset && !filters.document) setClearPending(false);
  useEffect(() => {
    if (clearPending) apply({ asset: "", document: "" });
  }, [clearPending, apply]);
  const effective: InventoryFilters = clearPending ? { ...filters, asset: "", document: "", offset: 0 } : filters;

  // --- data
  const params = projectId ? inventoryListParams(projectId, effective) : null;
  const inventory = useResource(`sbom-inventory:${JSON.stringify(params)}`, (signal) => listSbomInventory(params!, signal),
                                { enabled: params !== null, keepPreviousOnReload: true });
  const stale = inventory.state.kind === "error" ? staleFilter(inventory.state.error) : null;
  useEffect(() => {
    if (stale && filtersRef.current[stale.key]) {
      setNotice(stale.notice);
      apply({ [stale.key]: "" });
    }
  }, [stale, apply]);

  // The last page of this project stays on screen while the next one loads.
  const [lastPage, setLastPage] = useState<{ project: string | null; page: SbomInventoryPage } | null>(null);
  if (inventory.state.kind === "ready" && lastPage?.page !== inventory.state.data) setLastPage({ project: projectId, page: inventory.state.data });
  const loading = inventory.state.kind === "loading";
  const shown: SbomInventoryPage | null = inventory.state.kind === "ready" ? inventory.state.data
    : loading && lastPage?.project === projectId ? lastPage.page : null;
  // Busy: the next page is loading, or Refresh re-reads the shown page (keepPreviousOnReload reports it as `refreshing`).
  const busy = (loading && shown !== null) || inventory.refreshing;

  const header = (
    <SbomPageHeader
      title="Component Inventory"
      description="Explore software components discovered across your project's SBOM documents."
      actions={projectId && (
        <Button size="sm" variant="ghost" onClick={inventory.reload} disabled={loading}
                icon={<RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
      )}
    />
  );
  if (!projectId) return <div className="space-y-4">{header}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;

  const active = hasActiveInventoryFilters(effective);
  const activeCount = [effective.q, effective.type, effective.asset, effective.document, effective.files].filter(Boolean).length;
  const clearFilters = () => {
    setSearchText("");
    setNotice(null);
    apply({ q: "", type: "", asset: "", document: "", files: false });
  };

  const columns: Column<SbomInventoryItem, ColumnKey>[] = [
    { key: "component", header: "Component", sortable: true, className: "max-w-sm", render: (c) => (
      <div className="min-w-0">
        <p className="font-medium text-text-main break-words">{c.name}</p>
        {c.group_name && <p className="text-xs text-text-muted break-words">{c.group_name}</p>}
        {c.purl && <p className="font-mono text-[11px] text-text-dim break-all">{c.purl}</p>}
        <p className="text-xs text-text-muted sm:hidden">{c.version ?? "No version"}</p>
      </div>
    ) },
    { key: "version", header: "Version", hideBelow: "sm", render: (c) => c.version ?? <span className="text-text-muted">—</span> },
    { key: "type", header: "Type", hideBelow: "md", render: (c) => (
      <span title={c.component_type && !isComponentType(c.component_type) ? "Type outside the standard vocabulary" : undefined}>
        {componentTypeLabel(c.component_type)}
      </span>
    ) },
    { key: "documents", header: "Documents", align: "right", sortable: true, render: (c) => c.document_count },
    { key: "occurrences", header: "Occurrences", align: "right", sortable: true, hideBelow: "lg", render: (c) => c.occurrence_count },
    { key: "licenses", header: "Licences", hideBelow: "xl", className: "max-w-xs", render: (c) => {
      const values = licenseValues(c.licenses);
      return (
        <span className="text-xs">
          {values.length ? values.join(", ") : <span className="text-text-muted">—</span>}
          {c.licenses_truncated && (
            <span className="ml-1 rounded bg-surface-raised px-1 py-0.5 text-[10px] text-text-muted" title="More licences exist than are listed here">+ more</span>
          )}
        </span>
      );
    } },
    { key: "last_seen", header: "Last seen", hideBelow: "lg", render: (c) => (
      <span title={new Date(c.last_seen_at).toLocaleString()}>{new Date(c.last_seen_at).toLocaleDateString()}</span>
    ) },
  ];
  const sort: SortSpec<ColumnKey> = { key: SORT_COLUMN[effective.sort], order: effectiveOrder(effective) };

  let body;
  if (shown) {
    if (shown.total === 0) {
      body = active ? (
        <EmptyState title="No matching components" action={<Button size="sm" variant="primary" onClick={clearFilters}>Clear filters</Button>}>
          No component in this project matches the current search and filters.
        </EmptyState>
      ) : (
        <EmptyState title="No components yet" action={<Button size="sm" variant="primary" onClick={onOpenDocuments}>Open SBOM Documents</Button>}>
          Components appear here once SBOM documents of this project have been imported.
        </EmptyState>
      );
    } else if (shown.items.length === 0) {
      body = (
        <EmptyState title="No components on this page" action={<Button size="sm" variant="primary" onClick={() => apply({ offset: 0 })}>Go to the first page</Button>}>
          This page is past the end of the results.
        </EmptyState>
      );
    } else {
      body = (
        <div aria-busy={busy} className={busy ? "opacity-60 transition-opacity" : undefined}>
          <Table rows={shown.items} rowKey={(c) => c.identity_key} columns={columns} caption="Project component inventory"
                 onRowClick={(c) => onOpenComponent(c.identity_key)}
                 sort={sort} onSort={(s) => { const next = COLUMN_SORT[s.key]; if (next) apply({ sort: next, order: s.order }); }} />
          <Pagination total={shown.total} limit={shown.limit} offset={shown.offset} onOffsetChange={(offset) => apply({ offset })} noun="components" />
        </div>
      );
    }
  } else if (loading || stale) {
    body = <LoadingState>Loading components…</LoadingState>;
  } else {
    body = <ResourceState state={inventory.state} onRetry={inventory.reload}>{() => null}</ResourceState>;
  }

  return (
    <div className="space-y-4">
      {header}
      {notice && (
        <div role="status" className="flex items-start justify-between gap-3 rounded-lg border border-border bg-surface-raised/60 px-4 py-2 text-xs text-text-muted">
          {notice}
          <Button size="sm" variant="ghost" aria-label="Dismiss" onClick={() => setNotice(null)} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />} />
        </div>
      )}
      <Card className="overflow-hidden">
        <div className="space-y-3 border-b border-border px-5 py-3">
          <div className="flex flex-col gap-3 md:flex-row md:items-end">
            <FormField label="Search" hint="Name, group or package URL; matched literally." className="md:w-80">
              {(field) => (
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-text-muted" aria-hidden="true" />
                  <Input {...field} type="search" value={searchText} maxLength={INVENTORY_MAX_SEARCH_LENGTH} placeholder="Search components"
                         onChange={(e) => setSearchText(e.target.value)} className="pl-8" />
                </div>
              )}
            </FormField>
            <Button size="sm" variant="ghost" className="md:hidden" aria-expanded={filtersOpen} aria-controls="sbom-inventory-filters"
                    onClick={() => setFiltersOpen((open) => !open)} icon={<Filter className="h-3.5 w-3.5" aria-hidden="true" />}>
              Filters{activeCount ? ` (${activeCount})` : ""}
            </Button>
          </div>
          <div id="sbom-inventory-filters" className={`${filtersOpen ? "flex" : "hidden"} flex-col gap-3 md:flex md:flex-row md:flex-wrap md:items-start`}>
            <FormField label="Component type">
              {(field) => (
                <Select {...field} value={effective.type} placeholder="All types" options={COMPONENT_TYPE_OPTIONS}
                        onChange={(v) => apply({ type: v })} className="md:min-w-[11rem]" />
              )}
            </FormField>
            <SbomAssetFilter key={projectId} projectId={projectId} value={effective.asset} onChange={(asset) => apply({ asset })} />
            <SbomDocumentPicker projectId={projectId} value={effective.document || null} onChange={(id) => apply({ document: id ?? "" })} />
            <label className="flex items-center gap-2 self-center text-xs text-text-muted md:mt-5"
                   title="Image SBOMs list every file as a component; they are hidden unless asked for">
              <input type="checkbox" className="h-4 w-4 accent-primary" checked={effective.files || effective.type === "file"}
                     disabled={effective.type === "file"} onChange={(e) => apply({ files: e.target.checked })} />
              Include file entries
            </label>
          </div>
          <div className={`${filtersOpen ? "flex" : "hidden"} flex-col gap-3 md:flex md:flex-row md:flex-wrap md:items-end`}>
            <FormField label="Sort by">
              {(field) => <Select {...field} value={effective.sort} options={SORT_OPTIONS} onChange={(v) => v && apply({ sort: v })} className="md:w-44" />}
            </FormField>
            <FormField label="Order">
              {(field) => <Select {...field} value={effectiveOrder(effective)} options={ORDER_OPTIONS} onChange={(v) => v && apply({ order: v })} className="md:w-36" />}
            </FormField>
            <FormField label="Rows per page">
              {(field) => <Select {...field} value={String(effective.limit)} options={PAGE_SIZE_OPTIONS} onChange={(v) => apply({ limit: Number(v) })} className="md:w-36" />}
            </FormField>
            <Button size="sm" variant="ghost" onClick={clearFilters} disabled={!active && !searchText}
                    icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Clear filters</Button>
            <p className="text-[11px] text-text-dim md:ml-auto md:self-center" aria-live="polite">
              {shown ? `${shown.total} component version${shown.total === 1 ? "" : "s"}${busy ? " · updating…" : ""}` : ""}
            </p>
          </div>
        </div>
        {body}
      </Card>
    </div>
  );
}
