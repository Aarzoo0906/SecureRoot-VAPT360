/**
 * Component detail (checkpoint 5C.4): one component version of the selected
 * project, `#/sbom-inventory/<identity_key>/<section>?<inventory filters>`.
 *
 * Data: GET /api/v1/sbom/components/{identity_key}?project_id=&limit=&offset=
 * (services/sbomInventory.ts). One request returns the metadata, licences,
 * checksums, other versions and ONE page of occurrences (limit/offset page the
 * occurrences only), so paging occurrences re-reads the detail; the previous
 * page stays visible (dimmed) meanwhile.
 *
 * - Nothing is requested without a selected project or with an invalid
 *   identity key (64 lowercase hex characters).
 * - The resource key includes the project, the key and the occurrence
 *   offset: outdated requests are aborted and late answers ignored; a project
 *   switch never shows the previous project's component.
 * - Errors show curated messages by status (utils/sbomInventory.ts); the
 *   server's own text is not shown. Viewers keep the app-wide access states.
 * - Dependencies and Dependents (checkpoint 5C.5) are server-paged lists from
 *   GET .../{identity_key}/relationships (SbomComponentRelationships.tsx),
 *   requested only on their tab and only once the detail has loaded. Refresh
 *   re-reads the detail and the open relationship page.
 * - Vulnerabilities (Phase 2A, 2A.4) is a fifth tab, present only while the
 *   "sbom-vulnerabilities" module is enabled (SbomComponentVulnerabilities.tsx).
 */
import { ArrowLeft, ExternalLink, RefreshCw } from "lucide-react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useAuth } from "../../hooks/useAuth";
import { useComponentRelationships } from "../../hooks/useComponentRelationships";
import { useProject } from "../../hooks/useProject";
import { useResource } from "../../hooks/useResource";
import { ApiError } from "../../services/api";
import { getSbomInventoryComponent, type SbomComponentOccurrence, type SbomComponentVersion, type SbomInventoryComponentDetail } from "../../services/sbomInventory";
import { accessErrorView } from "../../utils/permissions";
import { formatLabel } from "../../utils/sbom";
import {
  COMPONENT_DETAIL_TABS, componentDetailErrorView, componentTypeLabel, countLabel, DETAIL_CHECKSUM_CAP, DETAIL_LICENSE_CAP,
  isIdentityKey, licenseValues, OCCURRENCE_PAGE_SIZE, OTHER_VERSIONS_CAP, relationshipDirection, truncationNote, versionLabel,
  VULNERABILITIES_TAB, type ComponentDetailTab,
} from "../../utils/sbomInventory";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { Pagination } from "../ui/Pagination";
import { AccessErrorState, EmptyState, ErrorState, LoadingState } from "../ui/States";
import { Table, type Column } from "../ui/Table";
import { SbomProjectRequired } from "./SbomCommon";
import { RelationshipsPanel } from "./SbomComponentRelationships";
import { SbomComponentVulnerabilities } from "./SbomComponentVulnerabilities";

interface Props {
  identityKey: string;
  tab: ComponentDetailTab;
  onTab: (tab: ComponentDetailTab) => void;
  /** Back to the inventory list, with its filters and page. */
  onBack: () => void;
  /** Another version of the same package, or a resolved related component (same project). */
  onOpenComponent: (identityKey: string) => void;
  /** The SBOM document of an occurrence, on its Components tab. */
  onOpenDocument: (documentId: string) => void;
  onOpenProjects: () => void;
  /** The "sbom-vulnerabilities" module is enabled: show the Vulnerabilities tab. */
  vulnerabilitiesEnabled?: boolean;
  /** Open a vulnerability of this project (`#/sbom-vulnerabilities/<id>`). */
  onOpenVulnerability?: (vulnId: string) => void;
  /** Phase 2B: VEX statements and decisions for this component, shown on the Vulnerabilities tab ("sbom-vex" module only). */
  vexPanel?: ReactNode;
}

const TAB_LABELS: Record<ComponentDetailTab, string> = {
  overview: "Overview", occurrences: "Occurrences", dependencies: "Dependencies", dependents: "Dependents", vulnerabilities: "Vulnerabilities",
};

const when = (iso: string) => new Date(iso).toLocaleString();

function Field({ label, children, mono = false, wide = false }: { label: string; children: ReactNode; mono?: boolean; wide?: boolean }) {
  return (
    <div className={`min-w-0 ${wide ? "md:col-span-2 xl:col-span-3" : ""}`}>
      <dt className="text-[11px] font-medium uppercase tracking-wide text-text-dim">{label}</dt>
      <dd className={`mt-1 text-sm text-text-main ${mono ? "font-mono text-xs break-all" : "break-words"}`}>{children}</dd>
    </div>
  );
}

const notStated = <span className="text-text-muted">Not stated</span>;
const orNotStated = (value: string | null | undefined) => (value ? value : notStated);

export function SbomComponentDetail({
  identityKey, tab, onTab, onBack, onOpenComponent, onOpenDocument, onOpenProjects, vulnerabilitiesEnabled = false, onOpenVulnerability,
  vexPanel,
}: Props) {
  const { projectId } = useProject();
  const { user } = useAuth();
  const valid = isIdentityKey(identityKey);
  const scope = `${projectId ?? ""}:${identityKey}`;
  // Occurrence page: back to the first page for another component or project.
  const [occurrenceOffset, setOccurrenceOffset] = useState(0);
  const [offsetScope, setOffsetScope] = useState(scope);
  if (offsetScope !== scope) {
    setOffsetScope(scope);
    setOccurrenceOffset(0);
  }
  const detail = useResource(
    `sbom-component:${scope}:${occurrenceOffset}`,
    (signal) => getSbomInventoryComponent(identityKey, { projectId: projectId ?? "", limit: OCCURRENCE_PAGE_SIZE, offset: occurrenceOffset }, signal),
    { enabled: valid && projectId !== null, keepPreviousOnReload: true },
  );
  // The last detail of THIS component in THIS project stays visible while another occurrence page loads.
  const [last, setLast] = useState<{ scope: string; data: SbomInventoryComponentDetail } | null>(null);
  if (detail.state.kind === "ready" && last?.data !== detail.state.data) setLast({ scope, data: detail.state.data });
  const loading = detail.state.kind === "loading";
  const shown = detail.state.kind === "ready" ? detail.state.data : loading && last?.scope === scope ? last.data : null;
  // Busy: another occurrence page is loading, or Refresh re-reads the shown component (keepPreviousOnReload).
  const busy = (loading && shown !== null) || detail.refreshing;
  // Dependencies / Dependents: only on their tab, and only once this component's detail is shown.
  const direction = relationshipDirection(tab);
  const relationships = useComponentRelationships(projectId, identityKey, direction, shown !== null && shown.identity_key === identityKey);

  const headingRef = useRef<HTMLHeadingElement>(null);
  const shownKey = shown?.identity_key ?? null;
  useEffect(() => { if (shownKey) headingRef.current?.focus(); }, [shownKey]);
  const tabsId = useId();

  const back = (
    <Button size="sm" variant="ghost" onClick={onBack} aria-label="Back to Component Inventory"
            icon={<ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />}>Component Inventory</Button>
  );
  if (!projectId) return <div className="space-y-3">{back}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;
  if (!valid) {
    return (
      <div className="space-y-3">
        {back}
        <Card><EmptyState title="Invalid component link">This link does not identify a component version. Open the component from the inventory.</EmptyState></Card>
      </div>
    );
  }
  if (!shown) {
    if (detail.state.kind === "error") {
      const status = detail.state.error instanceof ApiError ? detail.state.error.status : null;
      const access = accessErrorView(status, user?.role);
      const view = componentDetailErrorView(status);
      return (
        <div className="space-y-3">
          {back}
          <Card>
            {access ? <AccessErrorState error={detail.state.error} />
              : view.kind === "failed" ? <ErrorState title={view.title} message={view.message} onRetry={detail.reload} />
              : <EmptyState title={view.title}>{view.message}</EmptyState>}
          </Card>
        </div>
      );
    }
    return <div className="space-y-3">{back}<Card><LoadingState>Loading component…</LoadingState></Card></div>;
  }

  const c = shown;
  const licences = licenseValues(c.licenses);
  return (
    <div className="space-y-4" aria-busy={busy}>
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
        <div className="min-w-0">
          {back}
          <h2 ref={headingRef} tabIndex={-1} className="mt-2 break-words text-2xl font-semibold tracking-tight text-text-main focus:outline-none">{c.name}</h2>
          {c.group_name && <p className="text-sm text-text-muted break-words">{c.group_name}</p>}
          <p className="mt-1 text-sm text-text-muted">
            {versionLabel(c.version)} · {componentTypeLabel(c.component_type)} · {countLabel(c.document_count, "document")} · {countLabel(c.occurrence_count, "occurrence")}
          </p>
          {c.purl && <p className="mt-1 font-mono text-xs text-text-dim break-all" data-testid="component-purl">{c.purl}</p>}
        </div>
        <Button size="sm" variant="ghost" disabled={loading}
                onClick={() => { detail.reload(); if (direction) relationships.resource.reload(); }}
                icon={<RefreshCw className={`h-3.5 w-3.5 ${busy || (direction && relationships.busy) ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
      </div>

      <div role="tablist" aria-label="Component sections" className="flex flex-wrap gap-1 border-b border-border">
        {(vulnerabilitiesEnabled ? [...COMPONENT_DETAIL_TABS, VULNERABILITIES_TAB] : COMPONENT_DETAIL_TABS).map((t: ComponentDetailTab) => (
          <button key={t} id={`${tabsId}-${t}`} role="tab" type="button" aria-selected={tab === t} aria-controls={`${tabsId}-panel`}
                  onClick={() => onTab(t)}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === t ? "border-primary text-text-main" : "border-transparent text-text-muted hover:text-text-main"}`}>
            {TAB_LABELS[t]}
            {t === "occurrences" && <span className="ml-1.5 rounded-full bg-surface-raised px-1.5 text-[11px] text-text-muted">{c.occurrence_count}</span>}
          </button>
        ))}
      </div>

      <div id={`${tabsId}-panel`} role="tabpanel" aria-labelledby={`${tabsId}-${tab}`}>
        {tab === "overview" && <Overview c={c} licences={licences} onOpenComponent={onOpenComponent} />}
        {tab === "occurrences" && (
          <Occurrences c={c} busy={busy} onOffset={setOccurrenceOffset} onOpenDocument={onOpenDocument} />
        )}
        {direction && <RelationshipsPanel direction={direction} relationships={relationships} onOpenComponent={onOpenComponent} />}
        {tab === VULNERABILITIES_TAB && vulnerabilitiesEnabled && (
          <div className="space-y-4">
            <SbomComponentVulnerabilities projectId={projectId} identityKey={c.identity_key} onOpenVulnerability={onOpenVulnerability} />
            {vexPanel}
          </div>
        )}
      </div>
    </div>
  );
}

function Overview({ c, licences, onOpenComponent }: { c: SbomInventoryComponentDetail; licences: string[]; onOpenComponent: (key: string) => void }) {
  const licenceNote = truncationNote("licences", Math.min(c.licenses.length, DETAIL_LICENSE_CAP), c.licenses_truncated);
  const checksumNote = truncationNote("checksums", Math.min(c.checksums.length, DETAIL_CHECKSUM_CAP), c.checksums_truncated);
  const versionNote = truncationNote("versions", Math.min(c.other_versions.length, OTHER_VERSIONS_CAP), c.other_versions_truncated);
  const versionColumns: Column<SbomComponentVersion>[] = [
    { key: "version", header: "Version", render: (v) => <span className="font-medium text-text-main">{versionLabel(v.version)}</span> },
    { key: "purl", header: "Package URL", hideBelow: "md", className: "max-w-md",
      render: (v) => (v.purl ? <span className="font-mono text-[11px] break-all">{v.purl}</span> : <span className="text-text-muted">—</span>) },
    { key: "documents", header: "Documents", align: "right", render: (v) => v.document_count },
    { key: "last_seen", header: "Last seen", hideBelow: "lg", render: (v) => when(v.last_seen_at) },
  ];
  return (
    <div className="space-y-4">
      <Card>
        <dl className="grid gap-5 p-5 md:grid-cols-2 xl:grid-cols-3">
          <Field label="Name">{c.name}</Field>
          <Field label="Group">{orNotStated(c.group_name)}</Field>
          <Field label="Version">{c.version ? c.version : notStated}</Field>
          <Field label="Component type">{c.component_type ? componentTypeLabel(c.component_type) : notStated}</Field>
          <Field label="Package URL" mono>{orNotStated(c.purl)}</Field>
          <Field label="CPE" mono>{orNotStated(c.cpe)}</Field>
          <Field label="Supplier">{orNotStated(c.supplier)}</Field>
          <Field label="Publisher">{orNotStated(c.publisher)}</Field>
          <Field label="Documents">{countLabel(c.document_count, "document")}</Field>
          <Field label="Occurrences">{countLabel(c.occurrence_count, "occurrence")}</Field>
          <Field label="First seen">{when(c.first_seen_at)}</Field>
          <Field label="Last seen">{when(c.last_seen_at)}</Field>
          <Field label="Description" wide>{c.description ? <span className="whitespace-pre-line">{c.description}</span> : notStated}</Field>
        </dl>
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="p-5">
          <h3 id="component-licences" className="text-sm font-semibold text-text-main">Licences</h3>
          {licences.length ? (
            <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Licences">
              {licences.map((l) => <li key={l} className="rounded bg-surface-raised px-2 py-0.5 text-xs text-text-main">{l}</li>)}
            </ul>
          ) : <p className="mt-2 text-xs text-text-muted">{c.licenses_truncated ? "The licences of this component are not listed here." : "No licence stated in the SBOM documents."}</p>}
          {licenceNote && <p className="mt-2 text-[11px] text-text-dim">{licenceNote}</p>}
        </Card>
        <Card className="p-5">
          <h3 id="component-checksums" className="text-sm font-semibold text-text-main">Checksums</h3>
          {c.checksums.length ? (
            <ul className="mt-2 space-y-1.5" aria-label="Checksums">
              {c.checksums.map((h) => (
                <li key={`${h.algorithm}:${h.value}`} className="text-xs">
                  <span className="font-medium text-text-main">{h.algorithm}</span>{" "}
                  <span className="font-mono text-[11px] text-text-muted break-all">{h.value}</span>
                </li>
              ))}
            </ul>
          ) : <p className="mt-2 text-xs text-text-muted">No checksum stated in the SBOM documents.</p>}
          {checksumNote && <p className="mt-2 text-[11px] text-text-dim">{checksumNote}</p>}
        </Card>
      </div>
      <Card className="overflow-hidden">
        <div className="px-5 pt-4">
          <h3 className="text-sm font-semibold text-text-main">Other versions in this project</h3>
          <p className="text-xs text-text-muted">The same package at other versions, found in this project's SBOM documents.</p>
        </div>
        {c.other_versions.length ? (
          <Table rows={c.other_versions} rowKey={(v) => v.identity_key} columns={versionColumns} caption="Other versions"
                 onRowClick={(v) => onOpenComponent(v.identity_key)} />
        ) : <EmptyState compact title="No other versions">No other version of this package appears in this project.</EmptyState>}
        {versionNote && <p className="px-5 pb-3 text-[11px] text-text-dim">{versionNote}</p>}
      </Card>
    </div>
  );
}

function Occurrences({ c, busy, onOffset, onOpenDocument }: {
  c: SbomInventoryComponentDetail; busy: boolean; onOffset: (offset: number) => void; onOpenDocument: (documentId: string) => void;
}) {
  const page = c.occurrences;
  const columns: Column<SbomComponentOccurrence>[] = [
    { key: "document", header: "SBOM document", className: "max-w-xs", render: (o) => (
      <div className="min-w-0">
        <p className="font-medium text-text-main break-words">{o.document_name || o.file_name}</p>
        {o.document_name && o.document_name !== o.file_name && <p className="text-xs text-text-muted break-all">{o.file_name}</p>}
      </div>
    ) },
    { key: "format", header: "Format", hideBelow: "md",
      render: (o) => `${formatLabel(o.original_format, o.serialization)}${o.specification_version ? ` ${o.specification_version}` : ""}` },
    { key: "asset", header: "Asset", hideBelow: "lg", render: (o) => (o.asset_name ? o.asset_name : o.asset_id ? "Asset" : <span className="text-text-muted">—</span>) },
    { key: "imported", header: "Imported", hideBelow: "lg", render: (o) => when(o.imported_at) },
    { key: "position", header: "Position", align: "right", hideBelow: "xl", render: (o) => o.ordinal },
    { key: "reference", header: "Source reference", hideBelow: "xl", className: "max-w-xs",
      render: (o) => (o.source_reference ? <span className="font-mono text-[11px] break-all">{o.source_reference}</span> : <span className="text-text-muted">—</span>) },
    { key: "version", header: "Version", hideBelow: "sm", render: (o) => versionLabel(o.version) },
    { key: "open", header: <span className="sr-only">Open</span>, align: "right", render: (o) => (
      <Button size="sm" variant="ghost" onClick={() => onOpenDocument(o.sbom_document_id)}
              aria-label={`Open SBOM document ${o.document_name || o.file_name}`} icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>
        <span className="hidden sm:inline">Document</span>
      </Button>
    ) },
  ];
  return (
    <Card className="overflow-hidden">
      {page.total === 0 ? (
        <EmptyState title="No occurrences">No active SBOM document of this project lists this component version.</EmptyState>
      ) : page.items.length === 0 ? (
        <EmptyState title="No occurrences on this page" action={<Button size="sm" variant="primary" onClick={() => onOffset(0)}>Go to the first page</Button>}>
          This page is past the end of the occurrences.
        </EmptyState>
      ) : (
        <div className={busy ? "opacity-60 transition-opacity" : undefined}>
          <Table rows={page.items} rowKey={(o) => o.component_id} columns={columns} caption="Component occurrences" />
          <Pagination total={page.total} limit={page.limit} offset={page.offset} onOffsetChange={onOffset} noun="occurrences" />
        </div>
      )}
    </Card>
  );
}
