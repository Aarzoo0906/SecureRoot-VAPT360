/**
 * Container Images (Phase 3, module "container-scanning"): the image assets of the selected project with their
 * registry status, latest scan, current digest and SBOM; the detail view (`#/container-images/<asset_id>/<tab>`)
 * shows the image's prioritised vulnerabilities (Phase 2 analysis narrowed to the image's SBOM document, with
 * VEX and finding links), its scan history (digests, tag drift, import state) and the export.
 *
 * Scanning is an ordinary scan job with the container profile (authorization, scope approval, queue, worker);
 * importing the generated SBOM hands it to SBOM management and starts the project analysis.
 */
import { Download, FileSearch, PlayCircle, RefreshCw, UploadCloud } from "lucide-react";
import { useState, type ReactNode } from "react";
import { SbomPageHeader, SbomProjectRequired } from "../components/sbom/SbomCommon";
import { RiskBadge } from "../components/sbom/SbomRiskCommon";
import { MatchClassBadge, SourceSeverity } from "../components/sbom/SbomVulnerabilityCommon";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { FormField, Input, Select } from "../components/ui/FormField";
import { Pagination } from "../components/ui/Pagination";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import {
  exportImageVulnerabilities, getImage, imageReport, importScanResult, listImages, type ImageCriticality, type ImageDetail,
  type ImageFindings, type ImageListParams, type ImageScanResult, type ImageScanState, type ImageSort, type ImageSummary,
} from "../services/container";
import { createScanJob } from "../services/scanJobs";
import { listScanProfiles } from "../services/scanProfiles";
import { listSbomVulnerabilities, type VulnerabilityListItem } from "../services/sbomVulnerabilities";
import {
  canImport, driftNote, exportFileName, filenameFromDisposition, formatBytes, IMAGE_STATE_LABEL, IMAGE_TABS, imageState, imageTab,
  IMPORT_STATUS_LABEL, REGISTRY_STATUS_HINT, REGISTRY_STATUS_LABEL, shortDigest, type ImageState, type ImageTab,
} from "../utils/container";
import { saveBlob } from "../utils/download";
import { can, canInProject } from "../utils/permissions";

const TAB_LABELS: Record<ImageTab, string> = { overview: "Overview", vulnerabilities: "Vulnerabilities", history: "Scan history", digests: "Digests" };

const STATE_TONE: Record<ImageState, string> = {
  never_scanned: "bg-info/15 text-text-muted ring-info/40", scanning: "bg-primary/15 text-primary-fg ring-primary/40",
  scan_failed: "bg-critical/15 text-critical-fg ring-critical/40", import_pending: "bg-warning/15 text-warning-fg ring-warning/40",
  import_failed: "bg-critical/15 text-critical-fg ring-critical/40", ready: "bg-success/15 text-success-fg ring-success/40",
};

function Pill({ tone, children, title }: { tone: string; children: ReactNode; title?: string }) {
  return <span title={title} className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${tone}`}>{children}</span>;
}

function StatePill({ image }: { image: Pick<ImageSummary, "latest_job" | "latest_result"> }) {
  const state = imageState(image);
  return <Pill tone={STATE_TONE[state]}>{IMAGE_STATE_LABEL[state]}</Pill>;
}

function RegistryPill({ image }: { image: ImageSummary }) {
  const ok = image.registry_status === "ok";
  return <Pill tone={ok ? STATE_TONE.ready : STATE_TONE.import_pending} title={REGISTRY_STATUS_HINT[image.registry_status]}>
    {REGISTRY_STATUS_LABEL[image.registry_status]}</Pill>;
}

const message = (error: unknown) => (error instanceof ApiError ? error.message : "The request failed.");

interface Props {
  selectedId: string | null;
  section?: string;
  onOpen: (assetId: string | null, tab?: ImageTab) => void;
  onOpenProjects: () => void;
  onOpenRegistries: () => void;
  onOpenVulnerability: (vulnId: string) => void;
  onOpenDocument: (documentId: string) => void;
  onOpenAssets: () => void;
}

/** Queue a scan with the (operator-enabled) container profile; a disabled profile is explained, never bypassed. */
async function queueScan(projectId: string, assetId: string): Promise<string> {
  const profiles = await listScanProfiles({ module: "container" });
  const profile = profiles.find((p) => p.is_enabled && p.module === "container");
  if (!profile) throw new ApiError("The container scan profile is disabled. The platform operator enables it once the worker is configured.");
  const job = await createScanJob(projectId, { asset_id: assetId, profile_id: profile.id });
  return job.id;
}

export function ContainerImagesPage({ selectedId, section, onOpen, onOpenProjects, onOpenRegistries, onOpenVulnerability, onOpenDocument, onOpenAssets }: Props) {
  const { projectId, project } = useProject();
  const { user } = useAuth();
  const toast = useToast();
  const canScan = canInProject(user?.role, "runScans", project);           // scan and import need project write
  const canReport = can(user?.role, "generateReports");                     // the PDF needs project read only
  const [busy, setBusy] = useState<string | null>(null);
  // D-08: the list is a server-side page; search, filters and sort run in the backend.
  const [searchText, setSearchText] = useState("");
  const search = useDebouncedValue(searchText.trim());
  const [chosen, setChosen] = useState<Required<Omit<ImageListParams, "q">> & { offsetFor: string }>(
    { scanState: "", criticality: "", sort: "name", order: "asc", limit: 50, offset: 0, offsetFor: "" });
  // Any change except the page returns to the first page; a page chosen for another search does not apply.
  const patch = (change: Partial<Omit<typeof chosen, "offsetFor">>) =>
    setChosen((current) => ({ ...current, ...change, offset: "offset" in change ? change.offset ?? 0 : 0, offsetFor: search }));
  const { offsetFor, ...rest } = chosen;
  const listParams = { ...rest, offset: offsetFor === search ? rest.offset : 0 };
  const listKey = JSON.stringify({ projectId, search, ...listParams });
  const images = useResource(`container-images:${listKey}`, (signal) => listImages(projectId ?? "", { ...listParams, q: search }, signal),
                             { enabled: projectId !== null && !selectedId, keepPreviousOnReload: true });
  const filtered = Boolean(search || listParams.scanState || listParams.criticality);

  const scan = async (assetId: string, reload: () => void) => {
    if (!projectId) return;
    setBusy(assetId);
    try {
      await queueScan(projectId, assetId);
      toast.success("Scan queued. The worker re-checks authorization, pulls the image by verified digest and generates its SBOM.");
      reload();
    } catch (error) {
      toast.error(message(error));
    } finally {
      setBusy(null);
    }
  };

  if (selectedId && projectId) {
    return <ContainerImageDetail key={selectedId} assetId={selectedId} projectId={projectId} tab={imageTab(section)} canScan={canScan} canReport={canReport}
                                 onTab={(tab) => onOpen(selectedId, tab)} onBack={() => onOpen(null)} onScan={scan}
                                 onOpenVulnerability={onOpenVulnerability} onOpenDocument={onOpenDocument} busy={busy === selectedId} />;
  }

  const header = (
    <SbomPageHeader
      title="Container Images"
      description={project ? <>Container image assets of <span className="text-text-main">{project.name}</span>: scans, digests, SBOMs and vulnerabilities.</>
                           : "Container images of one project. Choose a project in the switcher above."}
      actions={projectId && (
        <>
          <Button size="sm" variant="ghost" onClick={images.reload}
                  icon={<RefreshCw className={`h-3.5 w-3.5 ${images.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          <Button size="sm" variant="secondary" onClick={onOpenRegistries}>Registries</Button>
        </>
      )}
    />
  );
  if (!projectId) return <div className="space-y-4">{header}<SbomProjectRequired onOpenProjects={onOpenProjects} /></div>;

  const columns: Column<ImageSummary>[] = [
    { key: "image", header: "Image", render: (i) => (
      <div className="min-w-0">
        <p className="truncate font-medium text-text-main">{i.name}</p>
        <p className="truncate font-mono text-xs text-text-muted" title={i.reference}>{i.reference}</p>
      </div>
    ), className: "max-w-sm" },
    { key: "registry", header: "Registry", render: (i) => <RegistryPill image={i} />, hideBelow: "lg" },
    { key: "state", header: "Status", render: (i) => <StatePill image={i} /> },
    { key: "digest", header: "Current digest", render: (i) => <span className="font-mono text-xs" title={i.current_digest ?? undefined}>{shortDigest(i.current_digest)}</span>, hideBelow: "md" },
    { key: "components", header: "Components", align: "right", render: (i) => i.component_count ?? "—", hideBelow: "md" },
    { key: "findings", header: "Active findings", align: "right", render: (i) => <FindingsCell findings={i.findings} />, hideBelow: "md" },
    { key: "scanned", header: "Last scan", render: (i) => (i.latest_result ? new Date(i.latest_result.created_at).toLocaleString() : "—"), hideBelow: "xl" },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (i) => (
      <div className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
        <Button size="sm" variant="ghost" onClick={() => onOpen(i.asset_id)}>View</Button>
        {canScan && <Button size="sm" variant="secondary" disabled={busy === i.asset_id || i.registry_status !== "ok" || imageState(i) === "scanning"}
                            onClick={() => scan(i.asset_id, images.reload)} icon={<PlayCircle className="h-3.5 w-3.5" aria-hidden="true" />}>Scan</Button>}
      </div>
    ) },
  ];

  return (
    <div className="space-y-4">
      {header}
      <Card className="overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-border px-5 py-3 md:flex-row md:flex-wrap md:items-end" data-testid="image-list-controls">
          <FormField label="Search">
            {(field) => <Input {...field} type="search" value={searchText} maxLength={200} placeholder="Name or image reference"
                               onChange={(e) => setSearchText(e.target.value)} className="md:w-64" />}
          </FormField>
          <FormField label="Scan state">
            {(field) => <Select {...field} value={listParams.scanState} placeholder="All images" options={SCAN_STATE_OPTIONS}
                                onChange={(v) => patch({ scanState: v as ImageScanState | "" })} className="md:w-40" />}
          </FormField>
          <FormField label="Criticality">
            {(field) => <Select {...field} value={listParams.criticality} placeholder="Any criticality" options={CRITICALITY_OPTIONS}
                                onChange={(v) => patch({ criticality: v as ImageCriticality | "" })} className="md:w-40" />}
          </FormField>
          <FormField label="Sort by">
            {(field) => <Select {...field} value={listParams.sort} options={SORT_OPTIONS} onChange={(v) => v && patch({ sort: v as ImageSort })} className="md:w-44" />}
          </FormField>
          <FormField label="Order">
            {(field) => <Select {...field} value={listParams.order} options={ORDER_OPTIONS} onChange={(v) => v && patch({ order: v as "asc" | "desc" })} className="md:w-36" />}
          </FormField>
          {filtered && <Button size="sm" variant="ghost" onClick={() => { setSearchText(""); patch({ scanState: "", criticality: "" }); }}>Clear filters</Button>}
        </div>
        <ResourceState state={images.state} onRetry={images.reload} isEmpty={(p) => p.total === 0}
                       empty={filtered
                         ? <EmptyState title="No images match these filters">Change or clear the search and filters.</EmptyState>
                         : <EmptyState title="No container images yet"
                                       action={<Button size="sm" variant="primary" onClick={onOpenAssets}>Open Assets</Button>}>
                             Register an asset of type "Container image" (e.g. ghcr.io/org/app:1.4.2), approve it in an authorization, then scan it here.
                           </EmptyState>}>
          {(page) => (
            <>
              {!page.feature.operator_registries && (
                <p className="border-b border-border bg-warning/10 px-5 py-2 text-xs text-warning-fg" data-testid="no-operator-registries">
                  No registry is allowed by the platform operator yet; images cannot be pulled until one is.
                </p>
              )}
              <Table rows={page.items} rowKey={(i) => i.asset_id} columns={columns} onRowClick={(i) => onOpen(i.asset_id)} caption="Container images" />
              <Pagination total={page.total} limit={page.limit} offset={page.offset} onOffsetChange={(offset) => patch({ offset })} noun="images" />
            </>
          )}
        </ResourceState>
      </Card>
    </div>
  );
}

const SCAN_STATE_OPTIONS = [{ value: "scanned", label: "Scanned" }, { value: "never_scanned", label: "Never scanned" }];
const CRITICALITY_OPTIONS = [{ value: "critical", label: "Critical" }, { value: "high", label: "High" },
                             { value: "medium", label: "Medium" }, { value: "low", label: "Low" }];
const SORT_OPTIONS = [{ value: "name", label: "Name" }, { value: "last_scanned", label: "Last scanned" },
                      { value: "open_findings", label: "Active findings" }, { value: "criticality", label: "Criticality" }];
const ORDER_OPTIONS = [{ value: "asc", label: "Ascending" }, { value: "desc", label: "Descending" }];

/** Active findings of the image in Finding Management; the critical and high counts are spelled out. */
function FindingsCell({ findings }: { findings?: ImageFindings | null }) {
  if (!findings || findings.open === 0) return <span className="text-text-dim">0</span>;
  const urgent = [findings.critical ? `${findings.critical} critical` : "", findings.high ? `${findings.high} high` : ""].filter(Boolean);
  return <span title={urgent.join(", ") || undefined}>{findings.open}{urgent.length ? <span className="text-xs text-text-muted"> ({urgent.join(", ")})</span> : null}</span>;
}

// ---------------------------------------------------------------- detail

interface DetailProps {
  assetId: string;
  projectId: string;
  tab: ImageTab;
  canScan: boolean;
  canReport: boolean;
  busy: boolean;
  onTab: (tab: ImageTab) => void;
  onBack: () => void;
  onScan: (assetId: string, reload: () => void) => void;
  onOpenVulnerability: (vulnId: string) => void;
  onOpenDocument: (documentId: string) => void;
}

function Field({ label, children, mono = false }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs uppercase tracking-wide text-text-muted">{label}</dt>
      <dd className={`mt-1 break-all text-sm text-text-main ${mono ? "font-mono text-xs" : ""}`}>{children ?? "—"}</dd>
    </div>
  );
}

function ContainerImageDetail({ assetId, projectId, tab, canScan, canReport, busy, onTab, onBack, onScan, onOpenVulnerability, onOpenDocument }: DetailProps) {
  const toast = useToast();
  const [working, setWorking] = useState(false);
  const detail = useResource(`container-image:${projectId}:${assetId}`, (signal) => getImage(assetId, projectId, signal),
                             { keepPreviousOnReload: true });

  const runImport = async (result: ImageScanResult) => {
    setWorking(true);
    try {
      const out = await importScanResult(result.id, projectId, true);
      const analysis = out.analysis?.started ? "Vulnerability analysis started." :
        out.analysis?.code === "analysis_already_running" ? "An analysis is already running; it will be refreshed next time." :
        out.analysis?.code ? `Analysis not started (${out.analysis.code}).` : "";
      toast.success(`Image SBOM imported. ${analysis}`.trim());
      detail.reload();
    } catch (error) {
      toast.error(message(error));
      detail.reload();
    } finally {
      setWorking(false);
    }
  };

  const runExport = async (image: ImageDetail, format: "csv" | "json" | "pdf") => {
    setWorking(true);
    try {
      const file = format === "pdf" ? await imageReport(image.asset_id, projectId)
                                    : await exportImageVulnerabilities(image.asset_id, projectId, format);
      saveBlob(file.blob, filenameFromDisposition(file.disposition) ?? exportFileName(image.current_digest, format));
    } catch (error) {
      toast.error(message(error));
    } finally {
      setWorking(false);
    }
  };

  return (
    <ResourceState state={detail.state} onRetry={detail.reload}>
      {(image) => {
        const latest = image.latest_result;
        return (
          <div className="space-y-4">
            <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
              <div className="min-w-0">
                <button type="button" onClick={onBack} className="text-xs text-text-muted hover:text-text-main">← Container images</button>
                <h1 className="mt-1 truncate text-xl font-semibold text-text-main">{image.name}</h1>
                <p className="truncate font-mono text-xs text-text-muted" title={image.reference}>{image.reference}</p>
                <div className="mt-2 flex flex-wrap items-center gap-2"><RegistryPill image={image} /><StatePill image={image} /></div>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="ghost" onClick={detail.reload}
                        icon={<RefreshCw className={`h-3.5 w-3.5 ${detail.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
                {canScan && <Button size="sm" variant="primary" disabled={busy || image.registry_status !== "ok" || imageState(image) === "scanning"}
                                    onClick={() => onScan(image.asset_id, detail.reload)}
                                    icon={<PlayCircle className="h-3.5 w-3.5" aria-hidden="true" />}>Scan image</Button>}
                {canScan && canImport(latest) && latest && (
                  <Button size="sm" variant="secondary" disabled={working} onClick={() => runImport(latest)}
                          icon={<UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />}>Import SBOM and analyse</Button>
                )}
                {image.sbom_document_id && (
                  <>
                    <Button size="sm" variant="ghost" onClick={() => onOpenDocument(image.sbom_document_id!)}
                            icon={<FileSearch className="h-3.5 w-3.5" aria-hidden="true" />}>Image SBOM</Button>
                    <Button size="sm" variant="ghost" disabled={working} onClick={() => runExport(image, "csv")}
                            icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}>CSV</Button>
                    <Button size="sm" variant="ghost" disabled={working} onClick={() => runExport(image, "json")}
                            icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}>JSON</Button>
                    {canReport && <Button size="sm" variant="ghost" disabled={working} onClick={() => runExport(image, "pdf")}
                                        icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}>PDF report</Button>}
                  </>
                )}
              </div>
            </div>
            {image.registry_status !== "ok" && (
              <p className="rounded-md border border-warning/40 bg-warning/10 px-4 py-2 text-sm text-warning-fg">{REGISTRY_STATUS_HINT[image.registry_status]}</p>
            )}
            {image.latest_job?.status === "failed" && image.latest_job.error_message && imageState(image) === "scan_failed" && (
              <p className="rounded-md border border-critical/40 bg-critical/10 px-4 py-2 text-sm text-critical-fg" data-testid="scan-error">
                Last scan failed: {image.latest_job.error_message}</p>
            )}

            <div role="tablist" aria-label="Container image sections" className="flex flex-wrap gap-1 border-b border-border">
              {IMAGE_TABS.map((t) => (
                <button key={t} role="tab" type="button" aria-selected={tab === t} onClick={() => onTab(t)}
                        className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === t ? "border-primary text-text-main" : "border-transparent text-text-muted hover:text-text-main"}`}>
                  {TAB_LABELS[t]}
                </button>
              ))}
            </div>

            <Card className="overflow-hidden">
              {tab === "overview" && (
                <dl className="grid gap-5 p-5 md:grid-cols-2 xl:grid-cols-3">
                  <Field label="Registry">{image.registry}</Field>
                  <Field label="Repository" mono>{image.repository}</Field>
                  <Field label="Tag">{image.tag}</Field>
                  <Field label="Pinned digest" mono>{image.pinned_digest ?? "Not pinned (the tag is resolved at each scan)"}</Field>
                  <Field label="Current digest" mono>{image.current_digest}</Field>
                  <Field label="Components">{image.component_count}</Field>
                  <Field label="Platform">{latest?.platform}</Field>
                  <Field label="Layers">{latest?.layer_count}</Field>
                  <Field label="Size (compressed / uncompressed)">{latest ? `${formatBytes(latest.compressed_bytes)} / ${formatBytes(latest.uncompressed_bytes)}` : null}</Field>
                  <Field label="Scanner">{latest ? `${latest.scanner} ${latest.scanner_version ?? ""}` : null}</Field>
                  <Field label="SBOM">{latest ? `${IMPORT_STATUS_LABEL[latest.import_status]}${latest.import_error_code ? ` (${latest.import_error_code})` : ""}` : null}</Field>
                  <Field label="Criticality / exposure">{`${image.criticality ?? "unknown"} / ${image.exposure ?? "unknown"}`}</Field>
                </dl>
              )}
              {tab === "vulnerabilities" && <ImageVulnerabilities image={image} projectId={projectId} onOpenVulnerability={onOpenVulnerability} />}
              {tab === "history" && <ImageHistory image={image} />}
              {tab === "digests" && (
                image.digests.length ? (
                  <Table rows={image.digests} rowKey={(d) => `${d.digest}:${d.platform}`} caption="Image digests" columns={[
                    { key: "digest", header: "Digest", render: (d) => <span className="font-mono text-xs" title={d.digest}>{shortDigest(d.digest, 24)}</span> },
                    { key: "current", header: "", render: (d) => (d.current ? <Pill tone={STATE_TONE.ready}>Current</Pill> : null) },
                    { key: "tag", header: "Tag", render: (d) => d.tag ?? "—" },
                    { key: "platform", header: "Platform", render: (d) => d.platform, hideBelow: "md" },
                    { key: "components", header: "Components", align: "right", render: (d) => d.component_count ?? "—" },
                    { key: "first", header: "First seen", render: (d) => new Date(d.first_seen_at).toLocaleString(), hideBelow: "lg" },
                    { key: "last", header: "Last seen", render: (d) => new Date(d.last_seen_at).toLocaleString() },
                  ]} />
                ) : <EmptyState compact title="No imported digests yet">A digest is recorded when a scan's SBOM is imported.</EmptyState>
              )}
            </Card>
          </div>
        );
      }}
    </ResourceState>
  );
}

/** Per-image vulnerability page size (RW-12, 2026-12-09): paged on the server instead of a fixed first 200 rows. */
const IMAGE_VULN_PAGE_SIZE = 50;

function ImageVulnerabilities({ image, projectId, onOpenVulnerability }: { image: ImageDetail; projectId: string; onOpenVulnerability: (id: string) => void }) {
  const documentId = image.sbom_document_id;
  // The offset belongs to one image SBOM: another document (a rescan) starts again at the first page.
  const [paging, setPaging] = useState({ offset: 0, forDocument: documentId });
  const offset = paging.forDocument === documentId ? paging.offset : 0;
  const page = useResource(`container-image-vulns:${projectId}:${documentId ?? ""}:${offset}`,
                           (signal) => listSbomVulnerabilities({ projectId, documentId, sort: "risk", limit: IMAGE_VULN_PAGE_SIZE, offset }, signal),
                           { enabled: documentId !== null, keepPreviousOnReload: true });
  if (!documentId) return <EmptyState compact title="No image SBOM yet">Scan the image and import its SBOM to see its vulnerabilities.</EmptyState>;
  const columns: Column<VulnerabilityListItem>[] = [
    { key: "id", header: "Vulnerability", render: (v) => (
      <div className="min-w-0"><p className="font-mono text-sm text-text-main">{v.canonical_id}</p>
        {v.summary && <p className="truncate text-xs text-text-muted">{v.summary}</p>}</div>), className: "max-w-md" },
    { key: "severity", header: "Severity", render: (v) => <SourceSeverity band={v.severity} /> },
    { key: "risk", header: "Risk", render: (v) => (v.risk ? <RiskBadge risk={v.risk} /> : "—"), hideBelow: "md" },
    { key: "match", header: "Match", render: (v) => <MatchClassBadge matchClass={v.best_match_class} short />, hideBelow: "md" },
    { key: "exploit", header: "Exploited", render: (v) => (v.exploit?.kev ? "KEV" : v.exploit?.epss != null ? `EPSS ${(v.exploit.epss * 100).toFixed(1)}%` : "—"), hideBelow: "lg" },
    { key: "vex", header: "VEX", render: (v) => (v.vex ? v.vex.effective.replaceAll("_", " ") : "—"), hideBelow: "lg" },
    { key: "components", header: "Components", align: "right", render: (v) => v.component_count, hideBelow: "md" },
    { key: "findings", header: "Findings", align: "right", render: (v) => v.findings?.linked ?? 0, hideBelow: "xl" },
  ];
  return (
    <ResourceState state={page.state} onRetry={page.reload} isEmpty={(p) => p.analysis === null || p.total === 0}
                   empty={<EmptyState compact title="No vulnerabilities to show">
                     No completed analysis covers this image yet, or none of its components matched an advisory.</EmptyState>}>
      {(p) => (
        <>
          <p className="border-b border-border px-5 py-2 text-xs text-text-muted" data-testid="image-vuln-scope">
            {p.total} {p.total === 1 ? "vulnerability" : "vulnerabilities"} in this image ({shortDigest(image.current_digest)}), from the project analysis of
            {" "}{p.analysis?.completed_at ? new Date(p.analysis.completed_at).toLocaleString() : "—"}. Open one to review evidence, record VEX decisions or promote it to a finding.
          </p>
          <Table rows={p.items} rowKey={(v) => v.canonical_id} columns={columns} onRowClick={(v) => onOpenVulnerability(v.canonical_id)} caption="Image vulnerabilities" />
          <Pagination total={p.total} limit={p.limit} offset={p.offset} noun="vulnerabilities"
                      onOffsetChange={(next) => setPaging({ offset: next, forDocument: documentId })} />
        </>
      )}
    </ResourceState>
  );
}

function ImageHistory({ image }: { image: ImageDetail }) {
  return (
    <div className="divide-y divide-border">
      {image.results.length ? (
        <Table rows={image.results} rowKey={(r) => r.id} caption="Image scan results" columns={[
          { key: "when", header: "Scanned", render: (r) => new Date(r.created_at).toLocaleString() },
          { key: "digest", header: "Digest", render: (r) => (
            <div><span className="font-mono text-xs" title={r.resolved_digest}>{shortDigest(r.resolved_digest)}</span>
              {r.digest_changed && <p className="text-xs text-warning-fg" title={driftNote(r) ?? undefined}>Tag moved</p>}</div>) },
          { key: "pinned", header: "Pinned", render: (r) => (r.requested_digest ? "Yes" : "No"), hideBelow: "lg" },
          { key: "import", header: "SBOM", render: (r) => IMPORT_STATUS_LABEL[r.import_status] + (r.import_error_code ? ` (${r.import_error_code})` : "") },
          { key: "layers", header: "Layers", align: "right", render: (r) => r.layer_count, hideBelow: "md" },
          { key: "size", header: "Size", align: "right", render: (r) => formatBytes(r.compressed_bytes), hideBelow: "md" },
          { key: "scanner", header: "Scanner", render: (r) => `${r.scanner} ${r.scanner_version ?? ""}`, hideBelow: "xl" },
        ]} />
      ) : <EmptyState compact title="No completed scans yet" />}
      {image.jobs.length > 0 && (
        <Table rows={image.jobs} rowKey={(j) => j.id} caption="Container scan jobs" columns={[
          { key: "created", header: "Queued", render: (j) => new Date(j.created_at).toLocaleString() },
          { key: "status", header: "Status", render: (j) => j.status },
          { key: "outcome", header: "Outcome", render: (j) => j.outcome ?? "—", hideBelow: "md" },
          { key: "error", header: "Detail", render: (j) => <span className="text-xs text-text-muted">{j.error_message ?? "—"}</span>, className: "max-w-md" },
        ]} />
      )}
    </div>
  );
}
