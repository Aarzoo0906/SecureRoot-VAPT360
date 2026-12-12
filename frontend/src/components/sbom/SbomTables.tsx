/**
 * Component and dependency tables of ONE SBOM document (the API lists them
 * per document; there is no project-wide inventory endpoint yet).
 *
 * Paging is done by the server (limit/offset). The search box filters the
 * rows of the page on screen only, because the endpoints have no search
 * parameter; the UI says so.
 */
import { AlertTriangle, Search } from "lucide-react";
import { useState, type ReactNode } from "react";
import { useResource } from "../../hooks/useResource";
import { listSbomComponents, listSbomDependencies, type SbomComponent, type SbomDependency, type SbomResolutionStatus } from "../../services/sbom";
import {
  componentMatches, dependencyMatches, licenseSummary, RESOLUTION_LABELS, relationshipLabel,
} from "../../utils/sbom";
import { Input, Select } from "../ui/FormField";
import { Pagination } from "../ui/Pagination";
import { EmptyState, ResourceState } from "../ui/States";
import { Table, type Column } from "../ui/Table";
import { ResolutionBadge } from "./SbomBadges";

const PAGE_SIZES = [{ value: "50", label: "50 per page" }, { value: "100", label: "100 per page" }, { value: "200", label: "200 per page" }];

function Toolbar({ search, onSearch, label, children, pageSize, onPageSize }: {
  search: string; onSearch: (v: string) => void; label: string; children?: ReactNode; pageSize: number; onPageSize: (n: number) => void;
}) {
  return (
    <div className="flex flex-col gap-2 border-b border-border px-5 py-3 md:flex-row md:items-center md:justify-between">
      <div className="relative w-full md:max-w-sm">
        <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-text-muted" aria-hidden="true" />
        <Input aria-label={label} placeholder={label} value={search} onChange={(e) => onSearch(e.target.value)} className="pl-8" />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {children}
        <Select aria-label="Rows per page" value={String(pageSize)} options={PAGE_SIZES} onChange={(v) => onPageSize(Number(v || 50))}
                className="w-auto" />
      </div>
    </div>
  );
}

const mono = "font-mono text-[11px] break-all";

export function ComponentsTable({ documentId }: { documentId: string }) {
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(50);
  const [search, setSearch] = useState("");
  const page = useResource(`sbom-components:${documentId}:${limit}:${offset}`, (signal) => listSbomComponents(documentId, { limit, offset }, signal),
                           { keepPreviousOnReload: true });
  const rows = (page.data?.items ?? []).filter((c) => componentMatches(c, search));
  const columns: Column<SbomComponent>[] = [
    { key: "name", header: "Component", render: (c) => (
      <div className="min-w-0">
        <p className="font-medium text-text-main">{c.name}</p>
        {c.group_name && <p className="text-xs text-text-muted">{c.group_name}</p>}
        {c.component_metadata?.primary === true && <p className="text-[11px] text-primary">Primary component</p>}
      </div>
    ) },
    { key: "version", header: "Version", render: (c) => c.version ?? <span className="text-text-muted">—</span> },
    { key: "type", header: "Type", render: (c) => c.component_type ?? <span className="text-text-muted">—</span>, hideBelow: "lg" },
    { key: "purl", header: "Package URL", render: (c) => c.purl ? <span className={mono}>{c.purl}</span> : <span className="text-text-muted">—</span>, hideBelow: "md", className: "max-w-xs" },
    { key: "cpe", header: "CPE", render: (c) => c.cpe ? <span className={mono}>{c.cpe}</span> : <span className="text-text-muted">—</span>, hideBelow: "xl", className: "max-w-xs" },
    { key: "license", header: "Licences", render: (c) => licenseSummary(c.licenses), hideBelow: "lg" },
    { key: "checksums", header: "Checksums", render: (c) => c.checksums.length
        ? <span className="text-xs" title={c.checksums.map((h) => `${h.algorithm}: ${h.value}`).join("\n")}>{c.checksums.map((h) => h.algorithm).join(", ")}</span>
        : <span className="text-text-muted">—</span>, hideBelow: "xl" },
  ];
  return (
    <div>
      <Toolbar label="Filter components on this page" search={search} onSearch={setSearch} pageSize={limit}
               onPageSize={(n) => { setLimit(n); setOffset(0); }} />
      <ResourceState state={page.state} onRetry={page.reload} isEmpty={(p) => p.total === 0}
                     empty={<EmptyState title="No components">This document lists no components.</EmptyState>}>
        {(p) => (
          <>
            {search && <p className="px-5 pt-3 text-xs text-text-muted">{rows.length} of {p.items.length} components on this page match. Search covers the current page only.</p>}
            <Table rows={rows} rowKey={(c) => c.id} columns={columns} caption="SBOM components" />
            <Pagination total={p.total} limit={p.limit} offset={p.offset} onOffsetChange={setOffset} noun="components" />
          </>
        )}
      </ResourceState>
    </div>
  );
}

const RESOLUTION_OPTIONS = (Object.keys(RESOLUTION_LABELS) as SbomResolutionStatus[]).map((value) => ({ value, label: RESOLUTION_LABELS[value] }));

function endpoint(reference: string, kind: unknown, resolved: boolean) {
  return (
    <div className="min-w-0">
      <span className={`${mono} ${resolved ? "text-text-main" : "text-warning-fg"}`}>{reference}</span>
      {!resolved && typeof kind === "string" && <p className="text-[11px] text-text-muted">{kind.replace(/_/g, " ")}</p>}
    </div>
  );
}

export function DependenciesTable({ documentId }: { documentId: string }) {
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(50);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<SbomResolutionStatus | "">("");
  const page = useResource(`sbom-dependencies:${documentId}:${status}:${limit}:${offset}`,
                           (signal) => listSbomDependencies(documentId, { resolutionStatus: status || null, limit, offset }, signal),
                           { keepPreviousOnReload: true });
  const rows = (page.data?.items ?? []).filter((d) => dependencyMatches(d, search));
  const columns: Column<SbomDependency>[] = [
    { key: "source", header: "Source", className: "max-w-xs",
      render: (d) => endpoint(d.source_reference, d.dependency_metadata?.source_kind, d.source_component_id !== null) },
    { key: "type", header: "Relationship", render: (d) => <span className="text-text-main">{relationshipLabel(d.relationship_type)}</span> },
    { key: "target", header: "Target", className: "max-w-xs",
      render: (d) => endpoint(d.target_reference, d.dependency_metadata?.target_kind, d.target_component_id !== null) },
    { key: "status", header: "Resolution", render: (d) => (
      <span className="inline-flex items-center gap-1">
        {d.resolution_status !== "resolved" && <AlertTriangle className="h-3.5 w-3.5 text-warning-fg" aria-label="Unresolved" />}
        <ResolutionBadge status={d.resolution_status} />
      </span>
    ) },
  ];
  return (
    <div>
      <Toolbar label="Filter relationships on this page" search={search} onSearch={setSearch} pageSize={limit}
               onPageSize={(n) => { setLimit(n); setOffset(0); }}>
        <Select aria-label="Resolution status" value={status} placeholder="All resolutions" options={RESOLUTION_OPTIONS}
                onChange={(v) => { setStatus(v); setOffset(0); }} className="w-auto" />
      </Toolbar>
      <ResourceState state={page.state} onRetry={page.reload} isEmpty={(p) => p.total === 0}
                     empty={<EmptyState title="No relationships">{status ? "No relationships with this resolution status." : "This document states no relationships."}</EmptyState>}>
        {(p) => (
          <>
            {search && <p className="px-5 pt-3 text-xs text-text-muted">{rows.length} of {p.items.length} relationships on this page match. Search covers the current page only.</p>}
            <Table rows={rows} rowKey={(d) => d.id} columns={columns} caption="SBOM dependency relationships" />
            <Pagination total={p.total} limit={p.limit} offset={p.offset} onOffsetChange={setOffset} noun="relationships" />
          </>
        )}
      </ResourceState>
    </div>
  );
}
