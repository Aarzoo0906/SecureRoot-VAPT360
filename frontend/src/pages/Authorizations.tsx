/**
 * Authorization management (Day 19), scoped to the project in the switcher.
 *
 * Data: `GET /projects/{id}/authorizations?status=` (array, ≤200, no total;
 * the status filter is server-side on the derived `effective_status`).
 * Search is client-side over the loaded rows. The detail drawer loads the
 * record, its scope entries, its approval history and the project's assets
 * (for the scope editor) — one request each, no per-row calls.
 *
 * Permissions follow the backend: analysts and admins read; only admins
 * create, edit, revoke, change scope or approve. The UI hides controls for
 * others; the API still enforces.
 */
import { ExternalLink, Pencil, Plus, RefreshCw, ScrollText, Search, ShieldCheck, ShieldOff, X } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { ApproveDialog } from "../components/authorizations/ApproveDialog";
import { AuthorizationFormDrawer, type AuthorizationEditor } from "../components/authorizations/AuthorizationFormDrawer";
import { RevokeDialog } from "../components/authorizations/RevokeDialog";
import { ScopeEditor } from "../components/authorizations/ScopeEditor";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Drawer } from "../components/ui/Drawer";
import { FilterSelect } from "../components/ui/FormField";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { MAX_ASSET_PAGE, listProjectAssets } from "../services/assets";
import { can } from "../utils/permissions";
import {
  EFFECTIVE_STATUSES, MAX_AUTHORIZATION_PAGE, getAuthorization, listApprovals, listProjectAuthorizations, listScopeEntries,
  type Authorization, type EffectiveStatus, type ScopeApproval,
} from "../services/authorizations";
import { assetTypeLabel } from "../utils/assets";
import { canEdit, effectiveStatusHint, effectiveStatusLabel, formatDateTime, invalidationLabel } from "../utils/authorizations";

interface AuthorizationsPageProps {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  onOpenProjects: () => void;
  onOpenAsset: (assetId: string) => void;
}

export function AuthorizationsPage({ selectedId, onSelect, onOpenProjects, onOpenAsset }: AuthorizationsPageProps) {
  const { user } = useAuth();
  const toast = useToast();
  const canManage = can(user?.role, "manageAuthorizations"); // admin — same guard as routes/authorizations.py and routes/scope.py
  const { projectId, project } = useProject();
  const [status, setStatus] = useState<EffectiveStatus | "">("");
  const [query, setQuery] = useState("");
  const [editor, setEditor] = useState<AuthorizationEditor | null>(null);
  const [version, setVersion] = useState(0);

  const authorizations = useResource(
    `authorizations:${projectId ?? ""}:${status}:${version}`,
    (signal) => listProjectAuthorizations(projectId ?? "", { limit: MAX_AUTHORIZATION_PAGE, status }, signal),
    { enabled: projectId !== null, keepPreviousOnReload: true },
  );
  const loaded = useMemo(() => authorizations.data ?? [], [authorizations.data]);
  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? loaded.filter((a) => [a.reference, a.authorized_party, a.authorized_by_name, a.document_reference].some((v) => v?.toLowerCase().includes(q))) : loaded;
  }, [loaded, query]);
  const projectName = project?.name ?? "project";
  const afterChange = (message: string, detail?: string) => { toast.success(message, detail); setVersion((n) => n + 1); };

  const columns: Column<Authorization, "reference" | "status" | "window" | "approval" | "actions">[] = [
    { key: "reference", header: "Authorization", className: "max-w-xs",
      render: (a) => (<><p className="truncate font-medium text-text-main">{a.reference}</p><p className="truncate text-[11px] text-text-dim">{a.authorized_party} · {a.authorized_by_name}</p></>) },
    { key: "status", header: "Status", render: (a) => <StatusBadge status={effectiveStatusLabel[a.effective_status]} /> },
    { key: "window", header: "Valid", hideBelow: "md", className: "whitespace-nowrap text-text-muted", render: (a) => `${formatDateTime(a.valid_from)} → ${formatDateTime(a.valid_until)}` },
    { key: "approval", header: "Approval", hideBelow: "sm", render: (a) => a.current_approval_id
        ? <span className="inline-flex items-center gap-1 text-success-fg"><ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />v{a.current_approval_version} current</span>
        : <span className="text-text-dim">none current</span> },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right",
      render: (a) => canManage && canEdit(a) ? (
        <span className="flex justify-end" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" aria-label={`Edit ${a.reference}`} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => setEditor({ mode: "edit", authorization: a, projectName })} />
        </span>
      ) : null },
  ];

  const header = (
    <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-text-main">Authorizations</h2>
        <p className="mt-1 text-sm text-text-muted">
          {project ? <>Written permissions for <span className="text-text-main">{project.name}</span>. An asset is assessable only when an active, approved authorization includes it and none excludes it.</>
                   : "Written permissions to assess a project's assets. Choose a project in the switcher above."}
        </p>
      </div>
      {projectId && (
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={authorizations.reload} icon={<RefreshCw className={`h-3.5 w-3.5 ${authorizations.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canManage && project && (
            <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create", projectId: project.id, projectName: project.name })} icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>
              Record Authorization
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
          <EmptyState icon={<ScrollText className="h-6 w-6" aria-hidden="true" />} title="No project selected" action={<Button size="sm" variant="primary" onClick={onOpenProjects}>Go to Projects</Button>}>
            Authorizations belong to a project. Pick one in the project switcher, or open a project and choose “Open in context”.
          </EmptyState>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {header}
      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-3">
          <label className="flex min-w-0 flex-1 items-center gap-2 rounded-lg border border-border bg-surface-base px-2.5 py-1.5 text-xs sm:max-w-xs">
            <Search className="h-3.5 w-3.5 shrink-0 text-text-dim" aria-hidden="true" />
            <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} maxLength={100} placeholder="Search reference, party, signatory" aria-label="Search loaded authorizations"
                   className="min-w-0 flex-1 bg-transparent text-text-main placeholder:text-text-dim focus:outline-none" />
            {query && <button type="button" onClick={() => setQuery("")} aria-label="Clear search" className="rounded p-0.5 text-text-dim hover:text-text-main"><X className="h-3.5 w-3.5" aria-hidden="true" /></button>}
          </label>
          <FilterSelect<EffectiveStatus> label="Status (server filter)" value={status} onChange={setStatus} placeholder="All statuses"
                        options={EFFECTIVE_STATUSES.map((s) => ({ value: s, label: effectiveStatusLabel[s] }))} />
          {authorizations.state.kind === "ready" && (
            <p className="text-xs text-text-muted" aria-live="polite">
              {query ? `${visible.length} of ${loaded.length} loaded match` : `${loaded.length} authorization${loaded.length === 1 ? "" : "s"}`}{status ? ` with status ${effectiveStatusLabel[status]}` : ""}
            </p>
          )}
        </div>
        <ResourceState state={authorizations.state} onRetry={authorizations.reload} loading={<LoadingState>Loading authorizations…</LoadingState>}
                       isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState icon={<ScrollText className="h-6 w-6" aria-hidden="true" />} title={status ? `No ${effectiveStatusLabel[status].toLowerCase()} authorizations` : "No authorizations yet"}
                                          action={status ? <Button size="sm" variant="ghost" onClick={() => setStatus("")}>Show all</Button>
                                                         : canManage && project && <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create", projectId: project.id, projectName: project.name })}>Record the first authorization</Button>}>
                         {canManage ? "Record the client's written permission, add the assets it covers, then approve the scope." : "An administrator records authorizations; you will see them here."}
                       </EmptyState>}>
          {() => visible.length === 0 ? (
            <EmptyState compact title="No authorizations match" action={<Button size="sm" variant="ghost" onClick={() => setQuery("")}>Clear search</Button>}>Search applies to the {loaded.length} loaded rows.</EmptyState>
          ) : (
            <Table rows={visible} columns={columns} rowKey={(a) => a.id} caption="Authorizations" selectedKey={selectedId} onRowClick={(a) => onSelect(a.id)} />
          )}
        </ResourceState>
      </Card>

      {selectedId && projectId && (
        <AuthorizationDetailDrawer id={selectedId} projectId={projectId} projectName={projectName} version={version} canManage={canManage}
                                   onClose={() => onSelect(null)} onOpenAsset={onOpenAsset}
                                   onEdit={(a) => setEditor({ mode: "edit", authorization: a, projectName })}
                                   onChanged={(message, detail) => afterChange(message, detail)} />
      )}
      {editor && (
        <AuthorizationFormDrawer editor={editor} onClose={() => setEditor(null)}
                                 onSaved={(a, created) => { setEditor(null); afterChange(created ? `Authorization ${a.reference} recorded.` : `Authorization ${a.reference} updated.`, created ? undefined : "Its previous approval, if any, is now invalidated."); if (created) onSelect(a.id); }} />
      )}
    </div>
  );
}

// --------------------------------------------------------------------------
// Detail drawer: record · scope · approvals · actions
// --------------------------------------------------------------------------
function AuthorizationDetailDrawer({ id, projectId, projectName, version, canManage, onClose, onOpenAsset, onEdit, onChanged }: {
  id: string; projectId: string; projectName: string; version: number; canManage: boolean; onClose: () => void;
  onOpenAsset: (assetId: string) => void; onEdit: (a: Authorization) => void; onChanged: (message: string, detail?: string) => void;
}) {
  const [local, setLocal] = useState(0);
  const key = `${id}:${version}:${local}`;
  const detail = useResource(`authorization:${key}`, (signal) => getAuthorization(id, signal), { keepPreviousOnReload: true });
  const scope = useResource(`authorization-scope:${key}`, (signal) => listScopeEntries(id, signal), { keepPreviousOnReload: true });
  const approvals = useResource(`authorization-approvals:${key}`, (signal) => listApprovals(id, signal), { keepPreviousOnReload: true });
  const assets = useResource(`assets:${projectId}`, (signal) => listProjectAssets(projectId, { limit: MAX_ASSET_PAGE }, signal), { keepPreviousOnReload: true });
  const [approving, setApproving] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [tab, setTab] = useState<"scope" | "approvals">("scope");
  const a = detail.data;
  const entries = scope.data ?? [];
  const history = approvals.data ?? [];
  const latest = history[0] ?? null;
  const refresh = () => setLocal((n) => n + 1);

  return (
    <Drawer open onClose={onClose} size="lg" title={a?.reference ?? "Authorization"}
            description={a ? `${projectName} · ${a.authorized_party} · signed by ${a.authorized_by_name}` : undefined}
            footer={a ? (
              <>
                {canManage && canEdit(a) && <Button size="sm" variant="ghost" onClick={() => setRevoking(true)} icon={<ShieldOff className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />}>Revoke</Button>}
                {canManage && canEdit(a) && <Button size="sm" variant="secondary" onClick={() => onEdit(a)} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>}
                {canManage && canEdit(a) && <Button size="sm" variant="primary" onClick={() => setApproving(true)} icon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}>Approve scope…</Button>}
              </>
            ) : undefined}>
      <ResourceState state={detail.state} onRetry={detail.reload} compact>
        {(auth) => (
          <div className="space-y-5 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={effectiveStatusLabel[auth.effective_status]} />
              <span className="text-xs text-text-dim">{effectiveStatusHint[auth.effective_status]}</span>
            </div>
            {auth.current_approval_id ? (
              <p className="flex items-start gap-2 rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-xs text-success-fg">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                Scope revision v{auth.current_approval_version} is current. Included assets are assessable while this authorization is active and within its validity window.
              </p>
            ) : (
              <p className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-fg">
                No current approval{latest ? ` — v${latest.version} was invalidated because ${invalidationLabel[latest.invalidation_reason ?? ""] ?? latest.invalidation_reason}` : ""}. Nothing under this authorization is assessable until the scope is approved.
              </p>
            )}
            <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-[9rem_1fr]">
              {([
                ["Valid from", formatDateTime(auth.valid_from)], ["Valid until", formatDateTime(auth.valid_until)],
                ["Stored status", auth.status], ["Document reference", auth.document_reference ?? "—"],
                ...(auth.revoked_at ? [["Revoked", `${formatDateTime(auth.revoked_at)} — ${auth.revoke_reason ?? ""}`]] : []),
                ["Created", formatDateTime(auth.created_at)], ["Updated", formatDateTime(auth.updated_at)],
                ["Id", <span className="font-mono text-text-dim">{auth.id}</span>],
              ] as [string, ReactNode][]).map(([label, value]) => (
                <div key={label} className="contents"><dt className="text-text-dim">{label}</dt><dd className="break-words text-text-main">{value}</dd></div>
              ))}
            </dl>

            <div role="tablist" aria-label="Authorization sections" className="flex gap-1 border-b border-border">
              {(["scope", "approvals"] as const).map((t) => (
                <button key={t} role="tab" type="button" aria-selected={tab === t} onClick={() => setTab(t)}
                        className={`-mb-px border-b-2 px-3 py-2 text-xs font-medium ${tab === t ? "border-primary text-text-main" : "border-transparent text-text-muted hover:text-text-main"}`}>
                  {t === "scope" ? `Scope (${entries.length})` : `Approval history (${history.length})`}
                </button>
              ))}
            </div>

            {tab === "scope" && (
              <ResourceState state={scope.state} onRetry={scope.reload} compact>
                {(rows) => (
                  <div className="space-y-3">
                    <ScopeEditor authorization={auth} entries={rows} assets={assets.data ?? []} canManage={canManage} onChanged={() => { refresh(); onChanged("Scope updated."); }} />
                    {rows.length > 0 && (
                      <ul className="flex flex-wrap gap-2 text-[11px]">
                        {rows.map((e) => (
                          <li key={e.id}><button type="button" onClick={() => onOpenAsset(e.asset_id)} className="inline-flex items-center gap-1 rounded-full border border-border px-2 py-0.5 text-text-muted hover:text-text-main">
                            <ExternalLink className="h-3 w-3" aria-hidden="true" />{assetTypeLabel[e.asset_type]} · {e.asset_target}</button></li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </ResourceState>
            )}
            {tab === "approvals" && (
              <ResourceState state={approvals.state} onRetry={approvals.reload} compact isEmpty={(rows) => rows.length === 0}
                             empty={<EmptyState compact title="Never approved">No revision has been approved yet.</EmptyState>}>
                {(rows) => <ApprovalHistory rows={rows} />}
              </ResourceState>
            )}
          </div>
        )}
      </ResourceState>

      {a && canManage && (   // admin-only dialogs are not even mounted for other roles
        <>
          <ApproveDialog open={approving} authorization={a} entries={entries} latestApproval={latest} onCancel={() => setApproving(false)}
                         onApproved={(ap) => { setApproving(false); refresh(); onChanged(`Scope approved as revision v${ap.version}.`); }} />
          <RevokeDialog open={revoking} authorization={a} onCancel={() => setRevoking(false)}
                        onRevoked={(r) => { setRevoking(false); refresh(); onChanged(`Authorization ${r.reference} revoked.`, "Its scope is frozen and nothing under it is assessable."); }} />
        </>
      )}
    </Drawer>
  );
}

function ApprovalHistory({ rows }: { rows: ScopeApproval[] }) {
  const [openId, setOpenId] = useState<string | null>(rows[0]?.id ?? null);
  return (
    <ol className="space-y-2">
      {rows.map((ap) => {
        const open = openId === ap.id;
        return (
          <li key={ap.id} className={`rounded-lg border px-3 py-2 text-xs ${ap.is_current ? "border-success/50 bg-success/5" : "border-border"}`}>
            <button type="button" onClick={() => setOpenId(open ? null : ap.id)} aria-expanded={open} className="flex w-full items-center justify-between gap-3 text-left">
              <span className="flex items-center gap-2">
                <span className="font-semibold text-text-main">v{ap.version}</span>
                {ap.is_current ? <span className="rounded-full bg-success/15 px-2 py-0.5 text-[11px] text-success-fg ring-1 ring-inset ring-success/40">current</span>
                               : <span className="rounded-full bg-info/15 px-2 py-0.5 text-[11px] text-text-muted ring-1 ring-inset ring-info/40">invalidated</span>}
              </span>
              <span className="text-text-dim">{formatDateTime(ap.approved_at)} · {ap.approved_by_name}</span>
            </button>
            {!ap.is_current && ap.invalidated_at && (
              <p className="mt-1 text-[11px] text-text-dim">Invalidated {formatDateTime(ap.invalidated_at)} because {invalidationLabel[ap.invalidation_reason ?? ""] ?? ap.invalidation_reason}.</p>
            )}
            {open && (
              <div className="mt-2 space-y-2 border-t border-border pt-2">
                <p className="text-[11px] text-text-dim">Approved by {ap.approved_by_name} ({ap.approved_by_email}). Snapshot of the authorization: {ap.authorization_snapshot.reference} · {ap.authorization_snapshot.authorized_party} · {formatDateTime(ap.authorization_snapshot.valid_from)} → {formatDateTime(ap.authorization_snapshot.valid_until)} · status {ap.authorization_snapshot.status}.</p>
                <ul className="divide-y divide-border rounded-lg border border-border">
                  {ap.entries_snapshot.map((e) => (
                    <li key={e.entry_id} className="flex items-center justify-between gap-3 px-3 py-1.5">
                      <span className="min-w-0"><span className="block truncate font-mono text-text-main">{e.target}</span><span className="text-[11px] text-text-dim">{assetTypeLabel[e.asset_type]}{e.reason ? ` · ${e.reason}` : ""}</span></span>
                      <span className={`text-[11px] ${e.decision === "included" ? "text-success-fg" : "text-critical-fg"}`}>{e.decision}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </li>
        );
      })}
    </ol>
  );
}
