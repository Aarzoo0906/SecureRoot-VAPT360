/**
 * Project management (Day 17).
 *
 * The backend has no global project list: projects live under clients
 * (`GET /clients/{id}/projects`). This page therefore loads the clients
 * (one request, ≤200) and then the projects of either the chosen client
 * (one request) or of every client (one request per client, in parallel,
 * which is the only way to show "all projects" with the current API; a
 * `GET /projects` endpoint would remove that fan-out). Client names come
 * from the clients list, never from per-row lookups.
 *
 * Search and status filtering are client-side over the loaded projects and
 * are labelled as such.
 */
import { ExternalLink, FolderKanban, Pencil, Plus, RefreshCw, Search, Trash2, X } from "lucide-react";
import { MAX_ASSET_PAGE, listProjectAssets } from "../services/assets";
import { AuthorizationFormDrawer } from "../components/authorizations/AuthorizationFormDrawer";
import { MAX_AUTHORIZATION_PAGE, listProjectAuthorizations } from "../services/authorizations";
import { effectiveStatusLabel } from "../utils/authorizations";
import { ScopeBadge } from "./Assets";
import { assetTypeLabel } from "../utils/assets";
import { useMemo, useState, type ReactNode } from "react";
import { AssetFormDrawer } from "../components/assets/AssetFormDrawer";
import { ProjectFormDrawer, type ProjectEditor } from "../components/projects/ProjectFormDrawer";
import { ProjectMembersPanel } from "../components/projects/ProjectMembersPanel";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FilterSelect } from "../components/ui/FormField";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource, type LoadState } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { can, isReadOnlyRole } from "../utils/permissions";
import { MAX_CLIENT_PAGE, listClients } from "../services/clients";
import {
  PROJECT_STATUSES, deleteProject, getProject, listClientProjects, projectPriorityLabel, projectStatusLabel, projectTypeLabel,
  projectTypeShortLabel, type Project, type ProjectPriority, type ProjectStatus,
} from "../services/projects";
import { currentProjectAction, filterProjects, formatDate, projectErrorMessage, sortProjects } from "../utils/projects";

const PRIORITY_STYLE: Record<ProjectPriority, string> = {
  low: "bg-info/15 text-text-muted ring-info/40",
  medium: "bg-primary/15 text-primary-fg ring-primary/40",
  high: "bg-high/15 text-high-fg ring-high/40",
  critical: "bg-critical/15 text-critical-fg ring-critical/40",
};

function PriorityBadge({ priority }: { priority: ProjectPriority }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${PRIORITY_STYLE[priority]}`}>
      {projectPriorityLabel[priority]}
    </span>
  );
}
import { formatDateTime } from "../utils/findings";

interface ProjectsPageProps {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  onOpenClient: (clientId: string) => void;
  /** Open an asset on the Assets page (the project becomes the current context). */
  onOpenAsset: (projectId: string, assetId: string) => void;
  /** Open the Authorizations page for this project (optionally one authorization). */
  onOpenAuthorizations: (projectId: string, authorizationId?: string) => void;
  /** Open the current project's workspace (the Assets page). */
  onOpenWorkspace: () => void;
}

export function ProjectsPage({ selectedId, onSelect, onOpenClient, onOpenAsset, onOpenAuthorizations, onOpenWorkspace }: ProjectsPageProps) {
  const { user } = useAuth();
  const toast = useToast();
  const canManage = can(user?.role, "manageProjects"); // admin (routes/projects.py)
  const [clientId, setClientId] = useState("");
  const [status, setStatus] = useState<ProjectStatus | "">("");
  const [query, setQuery] = useState("");
  const [editor, setEditor] = useState<ProjectEditor | null>(null);
  const [deleting, setDeleting] = useState<Project | null>(null);
  // Bumped after every mutation so an open detail drawer re-fetches its record.
  const [version, setVersion] = useState(0);
  const { projectId: currentProjectId, select: selectProject } = useProject();

  const clients = useResource("clients", (signal) => listClients({ limit: MAX_CLIENT_PAGE }, signal), { keepPreviousOnReload: true });
  const clientRows = useMemo(() => clients.data ?? [], [clients.data]);
  const clientNames = useMemo(() => new Map(clientRows.map((c) => [c.id, c.name])), [clientRows]);

  // Projects: one request for a chosen client, else one per client in parallel.
  const projectsKey = `projects:${clientId || clientRows.map((c) => c.id).join(",")}`;
  const projects = useResource(
    projectsKey,
    async (signal) => {
      const ids = clientId ? [clientId] : clientRows.map((c) => c.id);
      const pages = await Promise.all(ids.map((id) => listClientProjects(id, { limit: 200 }, signal)));
      return pages.flat();
    },
    { enabled: clients.state.kind === "ready", keepPreviousOnReload: true },
  );
  const loaded = useMemo(() => projects.data ?? [], [projects.data]);
  const visible = useMemo(
    () => sortProjects(filterProjects(loaded, { query, status, clientId: "" }, clientNames), clientNames),
    [loaded, query, status, clientNames],
  );
  const filtered = Boolean(query || status);
  // Clients must load before projects can; surface whichever stage is pending or failed.
  const listState: LoadState<Project[]> =
    clients.state.kind === "ready" ? projects.state : clients.state.kind === "error" ? clients.state : { kind: "loading" };
  const reloadAll = () => { clients.reload(); projects.reload(); };
  const afterChange = (message: string) => { toast.success(message); projects.reload(); setVersion((n) => n + 1); };

  const columns: Column<Project, "name" | "client" | "type" | "priority" | "status" | "dates" | "created" | "actions">[] = [
    { key: "name", header: "Project", className: "max-w-xs",
      render: (p) => (
        <>
          <p className="truncate font-medium text-text-main">
            {p.name}{currentProjectId === p.id && <span className="ml-1.5 text-[10px] font-normal text-primary">· current</span>}
          </p>
          {p.code && <p className="truncate font-mono text-[11px] text-text-muted">{p.code}</p>}
          {p.description && <p className="truncate text-[11px] text-text-dim">{p.description}</p>}
        </>
      ) },
    { key: "client", header: "Client", hideBelow: "sm", className: "text-text-muted",
      render: (p) => clientNames.get(p.client_id) ?? <span className="font-mono text-[11px]">{p.client_id}</span> },
    { key: "type", header: "Type", hideBelow: "lg", className: "whitespace-nowrap text-text-muted",
      render: (p) => p.project_type ? <span title={projectTypeLabel[p.project_type]}>{projectTypeShortLabel[p.project_type]}</span> : "—" },
    { key: "priority", header: "Priority", hideBelow: "md", render: (p) => <PriorityBadge priority={p.priority} /> },
    { key: "status", header: "Status", render: (p) => <StatusBadge status={projectStatusLabel[p.status]} /> },
    { key: "dates", header: "Dates", hideBelow: "md", className: "whitespace-nowrap text-text-muted",
      render: (p) => p.start_date || p.end_date ? `${formatDate(p.start_date)} → ${formatDate(p.end_date)}` : "—" },
    { key: "created", header: "Created", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (p) => formatDateTime(p.created_at) },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right",
      render: (p) => canManage ? (
        <span className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" aria-label={`Edit ${p.name}`} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => setEditor({ mode: "edit", project: p, clientName: clientNames.get(p.client_id) ?? p.client_id })} />
          <Button size="sm" variant="ghost" aria-label={`Delete ${p.name}`} icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />}
                  onClick={() => setDeleting(p)} />
        </span>
      ) : null },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Projects</h2>
          <p className="mt-1 text-sm text-text-muted">
            Engagements for a client. Assets, authorizations, scan jobs and findings belong to a project.
          </p>
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={reloadAll} icon={<RefreshCw className={`h-3.5 w-3.5 ${projects.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canManage && (
            <Button size="sm" variant="primary" disabled={clientRows.length === 0} title={clientRows.length === 0 ? "Create a client first" : undefined}
                    onClick={() => setEditor({ mode: "create", clients: clientRows, clientId: clientId || undefined })}
                    icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>
              Create Project
            </Button>
          )}
        </div>
      </div>

      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-3">
          <label className="flex min-w-0 flex-1 items-center gap-2 rounded-lg border border-border bg-surface-base px-2.5 py-1.5 text-xs sm:max-w-xs">
            <Search className="h-3.5 w-3.5 shrink-0 text-text-dim" aria-hidden="true" />
            <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} maxLength={100}
                   placeholder="Search name, code, description, client" aria-label="Search loaded projects"
                   className="min-w-0 flex-1 bg-transparent text-text-main placeholder:text-text-dim focus:outline-none" />
            {query && (
              <button type="button" onClick={() => setQuery("")} aria-label="Clear search" className="rounded p-0.5 text-text-dim hover:text-text-main">
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </label>
          <FilterSelect label="Client" value={clientId} onChange={setClientId} placeholder="All clients"
                        options={clientRows.map((c) => ({ value: c.id, label: c.name }))} />
          <FilterSelect<ProjectStatus> label="Status" value={status} onChange={setStatus} placeholder="All statuses"
                        options={PROJECT_STATUSES.map((s) => ({ value: s, label: projectStatusLabel[s] }))} />
          {projects.state.kind === "ready" && (
            <p className="text-xs text-text-muted" aria-live="polite">
              {filtered ? `${visible.length} of ${loaded.length} loaded projects match` : `${loaded.length} project${loaded.length === 1 ? "" : "s"}`}
              {!clientId && clientRows.length > 1 && <span className="text-text-dim"> · across {clientRows.length} clients</span>}
            </p>
          )}
        </div>

        <ResourceState state={listState} onRetry={reloadAll}
                       loading={<LoadingState>Loading projects…</LoadingState>}
                       isEmpty={(rows) => rows.length === 0}
                       empty={
                         clients.state.kind === "ready" && clientRows.length === 0 ? (
                           <EmptyState icon={<FolderKanban className="h-6 w-6" aria-hidden="true" />} title="No clients yet"
                                       action={<Button size="sm" onClick={() => onOpenClient("")}>Go to Clients</Button>}>
                             Projects belong to clients. Create a client first.
                           </EmptyState>
                         ) : (
                           <EmptyState icon={<FolderKanban className="h-6 w-6" aria-hidden="true" />} title={clientId ? "No projects for this client" : "No projects yet"}
                                       action={canManage && <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create", clients: clientRows, clientId: clientId || undefined })}>Create a project</Button>}>
                             {canManage ? "Create a project to start registering assets." : "An administrator creates projects; you will see them here."}
                           </EmptyState>
                         )}>
          {() => visible.length === 0 ? (
            <EmptyState compact title="No projects match" action={<Button size="sm" variant="ghost" onClick={() => { setQuery(""); setStatus(""); }}>Clear filters</Button>}>
              Search and status filters apply to the {loaded.length} loaded projects.
            </EmptyState>
          ) : (
            <Table rows={visible} columns={columns} rowKey={(p) => p.id} caption="Projects" selectedKey={selectedId} onRowClick={(p) => onSelect(p.id)} />
          )}
        </ResourceState>
      </Card>

      {selectedId && (
        <ProjectDetailDrawer id={selectedId} version={version} clientNames={clientNames} canManage={canManage} onClose={() => onSelect(null)}
                             onOpenClient={onOpenClient} onOpenAsset={onOpenAsset} onOpenAuthorizations={onOpenAuthorizations} onOpenWorkspace={onOpenWorkspace}
                             onEdit={(p) => setEditor({ mode: "edit", project: p, clientName: clientNames.get(p.client_id) ?? p.client_id })}
                             onDelete={setDeleting} />
      )}
      {editor && (
        <ProjectFormDrawer editor={editor} onClose={() => setEditor(null)}
                           onSaved={(p, created) => { setEditor(null); afterChange(created ? `Project “${p.name}” created.` : `Project “${p.name}” updated.`); }} />
      )}
      <DeleteProjectDialog project={deleting} clientName={deleting ? clientNames.get(deleting.client_id) : undefined} onCancel={() => setDeleting(null)}
                           onDeleted={(p) => {
                             setDeleting(null);
                             if (selectedId === p.id) onSelect(null);
                             if (currentProjectId === p.id) selectProject(null);   // never leave a deleted project in the switcher
                             afterChange(`Project “${p.name}” deleted.`);
                           }} />
    </div>
  );
}

// --------------------------------------------------------------------------
// Detail drawer
// --------------------------------------------------------------------------
function ProjectDetailDrawer({ id, version, clientNames, canManage, onClose, onOpenClient, onOpenAsset, onOpenAuthorizations, onOpenWorkspace, onEdit, onDelete }: {
  id: string; version: number; clientNames: ReadonlyMap<string, string>; canManage: boolean; onClose: () => void;
  onOpenClient: (clientId: string) => void; onOpenAsset: (projectId: string, assetId: string) => void;
  onOpenAuthorizations: (projectId: string, authorizationId?: string) => void; onOpenWorkspace: () => void;
  onEdit: (p: Project) => void; onDelete: (p: Project) => void;
}) {
  const detail = useResource(`project:${id}:${version}`, (signal) => getProject(id, signal), { keepPreviousOnReload: true });
  // One request for the project's assets; names/types/scope come from the list itself (no per-row lookups).
  const assets = useResource(`project-assets:${id}`, (signal) => listProjectAssets(id, { limit: MAX_ASSET_PAGE }, signal), { keepPreviousOnReload: true });
  const authorizations = useResource(`project-authorizations:${id}`, (signal) => listProjectAuthorizations(id, { limit: MAX_AUTHORIZATION_PAGE }, signal), { keepPreviousOnReload: true });
  const [recordingAuthorization, setRecordingAuthorization] = useState(false);
  const { projectId, project: current, select } = useProject();
  const { user } = useAuth();
  const canManageMembers = can(user?.role, "manageMembers");
  const canRecordAuthorization = can(user?.role, "manageAuthorizations");
  const canRegisterAsset = can(user?.role, "manageAssets");
  const toast = useToast();
  const [registering, setRegistering] = useState(false);
  const p = detail.data;
  const isCurrent = p !== null && projectId === p.id;
  const contextAction = currentProjectAction(isCurrent);
  const onContextAction = (project: Project) => {
    if (contextAction.kind === "open") { onOpenWorkspace(); return; }
    select(project.id);   // the provider re-reads GET /projects/{id}; a 404 clears it again
    toast.success(`“${project.name}” is now the current project.`, "Assets, Authorizations, Scans and Findings now open this project.");
  };
  return (
    <>
    {registering && p && (
      <AssetFormDrawer editor={{ mode: "create", projectId: p.id, projectName: p.name }} onClose={() => setRegistering(false)}
                       onSaved={(a) => { setRegistering(false); toast.success(`Asset “${a.name}” registered.`); assets.reload(); }} />
    )}
    {recordingAuthorization && p && (
      <AuthorizationFormDrawer editor={{ mode: "create", projectId: p.id, projectName: p.name }} onClose={() => setRecordingAuthorization(false)}
                               onSaved={(auth) => { setRecordingAuthorization(false); toast.success(`Authorization ${auth.reference} recorded.`); authorizations.reload(); }} />
    )}
    <Drawer open onClose={onClose} title={p?.name ?? "Project"}
            description={p ? `${clientNames.get(p.client_id) ?? "Client"} · created ${formatDateTime(p.created_at)} · updated ${formatDateTime(p.updated_at)}` : undefined}
            footer={p ? (
              <>
                {canManage && <Button size="sm" variant="ghost" onClick={() => onDelete(p)} icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />}>Delete</Button>}
                {canManage && <Button size="sm" variant="secondary" onClick={() => onEdit(p)} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>}
                <Button size="sm" variant="primary" title={contextAction.hint} onClick={() => onContextAction(p)}
                        icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>
                  {contextAction.label}
                </Button>
              </>
            ) : undefined}>
      <ResourceState state={detail.state} onRetry={detail.reload} compact>
        {(project) => (
          <div className="space-y-5">
          <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-[8rem_1fr]">
            {([
              ["Client", <button type="button" className="text-primary hover:underline" onClick={() => onOpenClient(project.client_id)}>{clientNames.get(project.client_id) ?? project.client_id}</button>],
              ["Project code", project.code ? <span className="font-mono">{project.code}</span> : "—"],
              ["Type", project.project_type ? projectTypeLabel[project.project_type] : "—"],
              ["Priority", <PriorityBadge priority={project.priority} />],
              ["Status", <StatusBadge status={projectStatusLabel[project.status]} />],
              ["Start date", formatDate(project.start_date)],
              ["End date", formatDate(project.end_date)],
              ["Description", project.description ? <span className="whitespace-pre-wrap">{project.description}</span> : "—"],
              ["Current project", isCurrent
                ? `Yes${current ? ` (${current.name})` : ""}. Assets, Authorizations, Scans and Findings open this project.`
                : "No. Use “Set as current project” below to work in it."],
              ["Id", <span className="font-mono text-text-dim">{project.id}</span>],
            ] as [string, ReactNode][]).map(([label, value]) => (
              <div key={label} className="contents">
                <dt className="text-text-dim">{label}</dt>
                <dd className="break-words text-text-main">{value}</dd>
              </div>
            ))}
          </dl>
          {canManageMembers && <ProjectMembersPanel projectId={project.id} projectName={project.name} />}
          <section aria-labelledby="project-authorizations-title">
            <div className="flex items-center justify-between gap-3">
              <h3 id="project-authorizations-title" className="text-xs font-semibold text-text-main">Authorizations{authorizations.data ? ` (${authorizations.data.length})` : ""}</h3>
              <span className="flex gap-1">
                <Button size="sm" variant="ghost" onClick={() => onOpenAuthorizations(project.id)} icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>{isReadOnlyRole(user?.role) ? "View" : "Manage"}</Button>
                {canRecordAuthorization && <Button size="sm" variant="secondary" onClick={() => setRecordingAuthorization(true)} icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>Record authorization</Button>}
              </span>
            </div>
            <p className="mt-1 text-[11px] text-text-dim">
              The client's written permission to test (engagement letter, reference, validity dates). Nothing in this project can be scanned until an authorization is recorded and its scope approved.
            </p>
            <ResourceState state={authorizations.state} onRetry={authorizations.reload} compact isEmpty={(rows) => rows.length === 0}
                           empty={<p className="mt-2 text-xs text-text-dim">No authorizations recorded. Assets cannot be assessed until one is recorded, scoped and approved.</p>}>
              {(rows) => (
                <ul className="mt-2 divide-y divide-border rounded-lg border border-border" aria-label="Project authorizations">
                  {rows.map((auth) => (
                    <li key={auth.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                      <span className="min-w-0">
                        <span className="block truncate font-medium text-text-main">{auth.reference}</span>
                        <span className="block truncate text-[11px] text-text-dim">{auth.authorized_party}{auth.current_approval_version ? ` · approval v${auth.current_approval_version}` : " · no current approval"}</span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1">
                        <StatusBadge status={effectiveStatusLabel[auth.effective_status]} />
                        <Button size="sm" variant="ghost" aria-label={`Open authorization ${auth.reference}`} onClick={() => onOpenAuthorizations(project.id, auth.id)}
                                icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />} />
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </ResourceState>
          </section>
          <section aria-labelledby="project-assets-title">
            <div className="flex items-center justify-between gap-3">
              <h3 id="project-assets-title" className="text-xs font-semibold text-text-main">Assets{assets.data ? ` (${assets.data.length})` : ""}</h3>
              {canRegisterAsset && <Button size="sm" variant="secondary" onClick={() => setRegistering(true)} icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>Register asset</Button>}
            </div>
            <p className="mt-1 text-[11px] text-text-dim">
              Targets to assess in this project: a domain, IP address, network range, web application, API or mobile app. Each target can be registered once per project; add it to an authorization's scope before scanning.
            </p>
            <ResourceState state={assets.state} onRetry={assets.reload} compact isEmpty={(rows) => rows.length === 0}
                           empty={<p className="mt-2 text-xs text-text-dim">No assets registered yet.{canRegisterAsset ? " Use “Register asset” to add the first target." : ""}</p>}>
              {(rows) => (
                <ul className="mt-2 divide-y divide-border rounded-lg border border-border" aria-label="Project assets">
                  {rows.map((a) => (
                    <li key={a.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                      <span className="min-w-0">
                        <span className="block truncate font-medium text-text-main">{a.name}</span>
                        <span className="block truncate font-mono text-[11px] text-text-dim">{assetTypeLabel[a.asset_type]} · {a.target}</span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1">
                        <ScopeBadge approved={a.is_in_scope} />
                        <Button size="sm" variant="ghost" aria-label={`Open asset ${a.name}`} onClick={() => onOpenAsset(project.id, a.id)}
                                icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />} />
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </ResourceState>
          </section>
          </div>
        )}
      </ResourceState>
    </Drawer>
    </>
  );
}

// --------------------------------------------------------------------------
// Delete confirmation
// --------------------------------------------------------------------------
export function DeleteProjectDialog({ project, clientName, onCancel, onDeleted }: {
  project: Project | null; clientName?: string; onCancel: () => void; onDeleted: (p: Project) => void;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState<string | null>(null);

  const confirm = async () => {
    if (!project || busy) return;
    setBusy(true);
    setConflict(null);
    try {
      await deleteProject(project.id);
      onDeleted(project);
    } catch (error) {
      const status = error instanceof ApiError ? error.status : null;
      const detail = error instanceof ApiError ? error.detail : null;
      const message = projectErrorMessage(status, detail, "delete");
      if (status === 409) setConflict(message);
      else { toast.error(message); if (status === 404) onDeleted(project); else onCancel(); }
    } finally {
      setBusy(false);
    }
  };

  return (
    <ConfirmDialog open={project !== null} title={project ? `Delete ${project.name}?` : "Delete project"} tone="danger"
                   confirmLabel="Delete project" busy={busy} requireText={project?.name}
                   onConfirm={confirm} onCancel={() => { setConflict(null); onCancel(); }}>
      <p>{clientName ? `Client: ${clientName}. ` : ""}Projects with assets, scan jobs or authorization records cannot be deleted; the server refuses and suggests archiving instead.</p>
      {conflict && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">{conflict}</p>}
    </ConfirmDialog>
  );
}
