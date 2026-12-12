/**
 * Asset inventory (Day 18), scoped to the project selected in the switcher.
 *
 * Data: `GET /projects/{id}/assets` (one request, ≤200, no total). The list
 * shows the backend-maintained `is_in_scope` flag ("approved for assessment
 * right now"); the detail drawer asks `GET /assets/{id}/authorization-status`
 * for the authoritative, reasoned decision. The frontend never approves
 * anything and offers no scan action here.
 *
 * Search, type and scope filters are client-side over the loaded rows.
 */
import { Boxes, Pencil, Plus, RefreshCw, Search, ShieldAlert, ShieldCheck, Trash2, X } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { AssetFormDrawer, type AssetEditor } from "../components/assets/AssetFormDrawer";
import { SpecificationSection } from "../components/specifications/SpecificationSection";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FilterSelect } from "../components/ui/FormField";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useModules } from "../hooks/useModules";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { can } from "../utils/permissions";
import {
  MAX_ASSET_PAGE, registrableAssetTypes, deleteAsset, getAsset, getAssetAuthorizationStatus, listProjectAssets, type Asset, type AssetType,
} from "../services/assets";
import { assetErrorMessage, assetTypeLabel, CRITICALITY_LABELS, decisionLabel, EXPOSURE_LABELS, filterAssets, type AssetFilters } from "../utils/assets";
import { formatDateTime } from "../utils/findings";

interface AssetsPageProps {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  onOpenProjects: () => void;
  /** Open the authorization that produced the decision (ids come from the backend response). */
  onOpenAuthorization: (authorizationId: string) => void;
}

export function AssetsPage({ selectedId, onSelect, onOpenProjects, onOpenAuthorization }: AssetsPageProps) {
  const { user } = useAuth();
  const toast = useToast();
  const canManage = can(user?.role, "manageAssets"); // admin, same rule as routes/assets.py
  const typeOptions = registrableAssetTypes(useModules().enabled.has("container-scanning"));
  const { projectId, project, state: projectState } = useProject();
  const [filters, setFilters] = useState<AssetFilters>({ query: "", type: "", scope: "" });
  const [editor, setEditor] = useState<AssetEditor | null>(null);
  const [deleting, setDeleting] = useState<Asset | null>(null);
  const [version, setVersion] = useState(0);

  const assets = useResource(`assets:${projectId ?? ""}:${version}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal),
                             { enabled: projectId !== null, keepPreviousOnReload: true });
  const loaded = useMemo(() => assets.data ?? [], [assets.data]);
  const visible = useMemo(() => filterAssets(loaded, filters), [loaded, filters]);
  const filtered = Boolean(filters.query || filters.type || filters.scope);
  const approvedCount = loaded.filter((a) => a.is_in_scope).length;
  const projectName = project?.name ?? "project";
  const afterChange = (message: string) => { toast.success(message); setVersion((n) => n + 1); };

  const columns: Column<Asset, "name" | "type" | "target" | "scope" | "created" | "actions">[] = [
    { key: "name", header: "Asset", className: "max-w-xs",
      render: (a) => (
        <>
          <p className="truncate font-medium text-text-main">{a.name}</p>
          {a.description && <p className="truncate text-[11px] text-text-dim">{a.description}</p>}
        </>
      ) },
    { key: "type", header: "Type", hideBelow: "sm", className: "text-text-muted", render: (a) => assetTypeLabel[a.asset_type] },
    { key: "target", header: "Target", className: "max-w-xs font-mono text-[11px] text-text-muted", render: (a) => <span className="block truncate">{a.target}</span> },
    { key: "scope", header: "Assessment", hideBelow: "md", render: (a) => <ScopeBadge approved={a.is_in_scope} /> },
    { key: "created", header: "Registered", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (a) => formatDateTime(a.created_at) },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right",
      render: (a) => canManage ? (
        <span className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" aria-label={`Edit ${a.name}`} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => setEditor({ mode: "edit", asset: a, projectName })} />
          <Button size="sm" variant="ghost" aria-label={`Delete ${a.name}`} icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />}
                  onClick={() => setDeleting(a)} />
        </span>
      ) : null },
  ];

  const header = (
    <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-text-main">Assets</h2>
        <p className="mt-1 text-sm text-text-muted">
          {project ? <>Inventory of <span className="text-text-main">{project.name}</span>. Registration records a target; assessment needs an approved authorization.</>
                   : "The inventory of targets for one project. Choose a project in the switcher above."}
        </p>
      </div>
      {projectId && (
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={assets.reload} icon={<RefreshCw className={`h-3.5 w-3.5 ${assets.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canManage && project && (
            <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create", projectId: project.id, projectName: project.name })}
                    icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>
              Register asset
            </Button>
          )}
        </div>
      )}
    </div>
  );

  if (!projectId) {
    return (
      <div className="space-y-4">
        {header}
        <Card>
          <EmptyState icon={<Boxes className="h-6 w-6" aria-hidden="true" />} title="No project selected"
                      action={<Button size="sm" variant="primary" onClick={onOpenProjects}>Go to Projects</Button>}>
            Assets belong to a project. Pick one in the project switcher in the top bar, or open a project and choose “Open in context”.
          </EmptyState>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {header}
      {projectState === "error" && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">The selected project could not be loaded.</p>}

      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-3">
          <label className="flex min-w-0 flex-1 items-center gap-2 rounded-lg border border-border bg-surface-base px-2.5 py-1.5 text-xs sm:max-w-xs">
            <Search className="h-3.5 w-3.5 shrink-0 text-text-dim" aria-hidden="true" />
            <input type="search" value={filters.query} onChange={(e) => setFilters((f) => ({ ...f, query: e.target.value }))} maxLength={100}
                   placeholder="Search name, target, description" aria-label="Search loaded assets"
                   className="min-w-0 flex-1 bg-transparent text-text-main placeholder:text-text-dim focus:outline-none" />
            {filters.query && (
              <button type="button" onClick={() => setFilters((f) => ({ ...f, query: "" }))} aria-label="Clear search" className="rounded p-0.5 text-text-dim hover:text-text-main">
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </label>
          <FilterSelect<AssetType> label="Type" value={filters.type} onChange={(v) => setFilters((f) => ({ ...f, type: v }))} placeholder="All types"
                        options={typeOptions.map((t) => ({ value: t, label: assetTypeLabel[t] }))} />
          <FilterSelect<"approved" | "not_approved"> label="Assessment" value={filters.scope} onChange={(v) => setFilters((f) => ({ ...f, scope: v }))} placeholder="Any"
                        options={[{ value: "approved", label: "Approved scope" }, { value: "not_approved", label: "Not approved" }]} />
          {assets.state.kind === "ready" && (
            <p className="text-xs text-text-muted" aria-live="polite">
              {filtered ? `${visible.length} of ${loaded.length} loaded assets match` : `${loaded.length} asset${loaded.length === 1 ? "" : "s"}`}
              <span className="text-text-dim"> · {approvedCount} in approved scope</span>
            </p>
          )}
        </div>

        <ResourceState state={assets.state} onRetry={assets.reload} loading={<LoadingState>Loading assets…</LoadingState>}
                       isEmpty={(rows) => rows.length === 0}
                       empty={
                         <EmptyState icon={<Boxes className="h-6 w-6" aria-hidden="true" />} title="No assets in this project"
                                     action={canManage && project && <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create", projectId: project.id, projectName: project.name })}>Register the first asset</Button>}>
                           {canManage ? "Register domains, IPs, ranges, web applications, APIs or mobile applications to build the inventory." : "An administrator registers assets; you will see them here."}
                         </EmptyState>}>
          {() => visible.length === 0 ? (
            <EmptyState compact title="No assets match" action={<Button size="sm" variant="ghost" onClick={() => setFilters({ query: "", type: "", scope: "" })}>Clear filters</Button>}>
              Filters apply to the {loaded.length} assets loaded for this project.
            </EmptyState>
          ) : (
            <Table rows={visible} columns={columns} rowKey={(a) => a.id} caption="Assets" selectedKey={selectedId} onRowClick={(a) => onSelect(a.id)} />
          )}
        </ResourceState>
      </Card>

      {selectedId && (
        <AssetDetailDrawer id={selectedId} version={version} projectName={projectName} canManage={canManage} onClose={() => onSelect(null)}
                           onOpenAuthorization={onOpenAuthorization}
                           onEdit={(a) => setEditor({ mode: "edit", asset: a, projectName })} onDelete={setDeleting} />
      )}
      {editor && (
        <AssetFormDrawer editor={editor} onClose={() => setEditor(null)}
                         onSaved={(a, created) => { setEditor(null); afterChange(created ? `Asset “${a.name}” registered.` : `Asset “${a.name}” updated.`); }} />
      )}
      <DeleteAssetDialog asset={deleting} onCancel={() => setDeleting(null)}
                         onDeleted={(a) => { setDeleting(null); if (selectedId === a.id) onSelect(null); afterChange(`Asset “${a.name}” deleted.`); }} />
    </div>
  );
}

export function ScopeBadge({ approved }: { approved: boolean }) {
  return approved ? (
    <span className="inline-flex items-center gap-1 rounded-full bg-success/15 px-2 py-0.5 text-[11px] font-medium text-success-fg ring-1 ring-inset ring-success/40">
      <ShieldCheck className="h-3 w-3" aria-hidden="true" /> Approved scope
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 rounded-full bg-info/15 px-2 py-0.5 text-[11px] font-medium text-text-muted ring-1 ring-inset ring-info/40">
      <ShieldAlert className="h-3 w-3" aria-hidden="true" /> Not approved
    </span>
  );
}

// --------------------------------------------------------------------------
// Detail drawer with the reasoned authorization decision
// --------------------------------------------------------------------------
function AssetDetailDrawer({ id, version, projectName, canManage, onClose, onOpenAuthorization, onEdit, onDelete }: {
  id: string; version: number; projectName: string; canManage: boolean; onClose: () => void; onOpenAuthorization: (authorizationId: string) => void;
  onEdit: (a: Asset) => void; onDelete: (a: Asset) => void;
}) {
  const detail = useResource(`asset:${id}:${version}`, (signal) => getAsset(id, signal), { keepPreviousOnReload: true });
  const decision = useResource(`asset-auth:${id}:${version}`, (signal) => getAssetAuthorizationStatus(id, undefined, signal), { keepPreviousOnReload: true });
  const a = detail.data;
  return (
    <Drawer open onClose={onClose} title={a?.name ?? "Asset"} size="lg"
            description={a ? `${assetTypeLabel[a.asset_type]} in ${projectName} · registered ${formatDateTime(a.created_at)} · updated ${formatDateTime(a.updated_at)}` : undefined}
            footer={a && canManage ? (
              <>
                <Button size="sm" variant="ghost" onClick={() => onDelete(a)} icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />}>Delete</Button>
                <Button size="sm" variant="primary" onClick={() => onEdit(a)} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>
              </>
            ) : undefined}>
      <ResourceState state={detail.state} onRetry={detail.reload} compact>
        {(asset) => (
          <div className="space-y-5 text-sm">
            <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-[8rem_1fr]">
              {([
                ["Type", assetTypeLabel[asset.asset_type]],
                ["Target", <span className="break-all font-mono text-text-main">{asset.target}</span>],
                ["Project", projectName],
                ["Description", asset.description ? <span className="whitespace-pre-wrap">{asset.description}</span> : "—"],
                ["Criticality", asset.criticality ? CRITICALITY_LABELS[asset.criticality] : "Unknown"],
                ["Exposure", asset.exposure ? EXPOSURE_LABELS[asset.exposure] : "Unknown"],
                ["Attributes", Object.keys(asset.attributes).length ? (
                  <ul className="space-y-0.5">
                    {Object.entries(asset.attributes).map(([k, v]) => (
                      <li key={k}><span className="font-mono text-text-dim">{k}</span>: <span className="break-all">{String(v)}</span></li>
                    ))}
                  </ul>
                ) : "—"],
                ["Id", <span className="font-mono text-text-dim">{asset.id}</span>],
              ] as [string, ReactNode][]).map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-text-dim">{label}</dt>
                  <dd className="break-words text-text-main">{value}</dd>
                </div>
              ))}
            </dl>

            <section aria-labelledby="asset-auth-title" className="rounded-lg border border-border p-4">
              <div className="flex items-center justify-between gap-3">
                <h3 id="asset-auth-title" className="text-xs font-semibold text-text-main">Assessment authorization</h3>
                <ScopeBadge approved={asset.is_in_scope} />
              </div>
              <ResourceState state={decision.state} onRetry={decision.reload} compact>
                {(d) => (
                  <div className="mt-3 space-y-2 text-xs">
                    <p className={`font-medium ${d.approved ? "text-success-fg" : "text-warning-fg"}`}>{decisionLabel[d.reason] ?? d.reason}</p>
                    <p className="text-text-muted">{d.detail}</p>
                    {d.authorization_reference && (
                      <p className="text-text-dim">Authorization{" "}
                        {d.authorization_id
                          ? <button type="button" onClick={() => onOpenAuthorization(d.authorization_id!)} className="font-mono text-primary hover:underline">{d.authorization_reference}</button>
                          : <span className="font-mono text-text-main">{d.authorization_reference}</span>}
                        {d.approval_version != null && <> · approval v{d.approval_version}</>}
                        {d.approved_at && <> · approved {formatDateTime(d.approved_at)}</>}</p>
                    )}
                    {d.evaluations.length > 0 && (
                      <ul className="divide-y divide-border rounded-lg border border-border">
                        {d.evaluations.map((e) => (
                          <li key={e.authorization_id} className="px-3 py-2">
                            <p className="text-text-main"><button type="button" onClick={() => onOpenAuthorization(e.authorization_id)} className="font-mono text-primary hover:underline">{e.reference}</button> · {e.status} · <span className="text-text-muted">{e.outcome}</span></p>
                            <p className="text-[11px] text-text-dim">{e.detail}</p>
                          </li>
                        ))}
                      </ul>
                    )}
                    <p className="text-[11px] text-text-dim">Evaluated {formatDateTime(d.evaluated_at)} by the backend scope validator. Exclusions override inclusions; this page cannot change the outcome.</p>
                  </div>
                )}
              </ResourceState>
            </section>

            {asset.asset_type === "api" && <SpecificationSection asset={asset} />}
          </div>
        )}
      </ResourceState>
    </Drawer>
  );
}

// --------------------------------------------------------------------------
// Delete confirmation
// --------------------------------------------------------------------------
export function DeleteAssetDialog({ asset, onCancel, onDeleted }: { asset: Asset | null; onCancel: () => void; onDeleted: (a: Asset) => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState<string | null>(null);
  const confirm = async () => {
    if (!asset || busy) return;
    setBusy(true);
    setConflict(null);
    try {
      await deleteAsset(asset.id);
      onDeleted(asset);
    } catch (error) {
      const status = error instanceof ApiError ? error.status : null;
      const detail = error instanceof ApiError ? error.detail : null;
      const message = assetErrorMessage(status, detail, "delete");
      if (status === 409) setConflict(message);
      else { toast.error(message); if (status === 404) onDeleted(asset); else onCancel(); }
    } finally {
      setBusy(false);
    }
  };
  return (
    <ConfirmDialog open={asset !== null} title={asset ? `Delete ${asset.name}?` : "Delete asset"} tone="danger" confirmLabel="Delete asset"
                   busy={busy} requireText={asset?.name} onConfirm={confirm} onCancel={() => { setConflict(null); onCancel(); }}>
      <p><span className="font-mono text-text-main">{asset?.target}</span>. Assets with scan jobs, findings or scope entries cannot be deleted; the server refuses rather than erasing history.</p>
      {conflict && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">{conflict}</p>}
    </ConfirmDialog>
  );
}
