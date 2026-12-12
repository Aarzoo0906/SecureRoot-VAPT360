/**
 * Client management (Day 16): list, search, detail, create, edit, delete.
 *
 * Data flow: this page → services/clients.ts → services/api.ts `request()`
 * → FastAPI /api/v1/clients. The backend list is a plain array (no total)
 * ordered by name with no server-side search, so search filters the loaded
 * page in the browser and the count shown is the count loaded.
 *
 * Roles come from the backend: analysts and admins can read; only admins see
 * the Create / Edit / Delete controls (the API would answer 403 anyway).
 */
import { Building2, ExternalLink, Mail, Pencil, Plus, RefreshCw, Search, Trash2, UserRound, X } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { ProjectFormDrawer } from "../components/projects/ProjectFormDrawer";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input, Select, Textarea } from "../components/ui/FormField";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { can } from "../utils/permissions";
import {
  CLIENT_STATUSES, MAX_CLIENT_PAGE, clientStatusLabel, createClient, deleteClient, getClient, listClientProjects, listClients,
  projectStatusLabel, updateClient, type Client, type ClientStatus,
} from "../services/clients";
import {
  CLIENT_LIMITS, EMPTY_CLIENT_FORM, clientErrorMessage, clientLocation, filterClients, formFromClient, toCreateBody, toUpdateBody,
  validateClientForm, websiteHref, type ClientFormErrors, type ClientFormValues,
} from "../utils/clients";

type ClientTextKey = Exclude<keyof ClientFormValues, "status">;
const STATUS_OPTIONS = CLIENT_STATUSES.map((value) => ({ value, label: clientStatusLabel[value] }));

/** External website link: only http(s) is ever rendered as a link; opens without referrer or opener. */
function WebsiteLink({ url }: { url: string | null }) {
  const href = websiteHref(url);
  if (!url) return <>—</>;
  if (!href) return <span className="font-mono">{url}</span>;
  return (
    <a className="inline-flex items-center gap-1 font-mono text-primary hover:underline" href={href} target="_blank" rel="noopener noreferrer nofollow">
      {url}<ExternalLink className="h-3 w-3" aria-hidden="true" />
    </a>
  );
}
import { formatDateTime } from "../utils/findings";

interface ClientsPageProps {
  /** Client whose details are open; from `#/clients/<id>`. */
  selectedId: string | null;
  /** The shell mirrors selection into the hash (replace). */
  onSelect: (id: string | null) => void;
  /** Navigate to a project's detail on the Projects page. */
  onOpenProject: (projectId: string) => void;
}

type Editor = { mode: "create" } | { mode: "edit"; client: Client } | null;

export function ClientsPage({ selectedId, onSelect, onOpenProject }: ClientsPageProps) {
  const { user } = useAuth();
  const toast = useToast();
  const canManage = can(user?.role, "manageClients"); // admin (routes/clients.py)
  const [offset, setOffset] = useState(0);
  const [query, setQuery] = useState("");
  const [editor, setEditor] = useState<Editor>(null);
  const [deleting, setDeleting] = useState<Client | null>(null);
  // Bumped after every mutation so an open detail drawer re-fetches its record.
  const [version, setVersion] = useState(0);

  const clients = useResource(`clients:${offset}`, (signal) => listClients({ limit: MAX_CLIENT_PAGE, offset }, signal),
                              { keepPreviousOnReload: true });
  const loaded = clients.data ?? [];
  const visible = filterClients(loaded, query);
  const pageFull = loaded.length === MAX_CLIENT_PAGE;

  const afterChange = (message: string) => {
    toast.success(message);
    clients.reload();
    setVersion((n) => n + 1);
  };

  const columns: Column<Client, "name" | "status" | "contact" | "industry" | "location" | "created" | "actions">[] = [
    { key: "name", header: "Client", className: "max-w-xs",
      render: (c) => (
        <>
          <p className="truncate font-medium text-text-main">{c.name}</p>
          {(c.description ?? c.notes) && <p className="truncate text-[11px] text-text-dim">{c.description ?? c.notes}</p>}
        </>
      ) },
    { key: "status", header: "Status", render: (c) => <StatusBadge status={clientStatusLabel[c.status]} /> },
    { key: "industry", header: "Industry", hideBelow: "md", className: "text-text-muted", render: (c) => c.industry ?? "—" },
    { key: "location", header: "Location", hideBelow: "lg", className: "text-text-muted", render: (c) => clientLocation(c) ?? "—" },
    { key: "contact", header: "Contact", hideBelow: "sm",
      render: (c) => (
        <>
          <p className="text-text-main">{c.contact_name ?? "—"}</p>
          {c.contact_email && <p className="truncate font-mono text-[11px] text-text-dim">{c.contact_email}</p>}
          {c.phone && <p className="truncate font-mono text-[11px] text-text-dim">{c.phone}</p>}
        </>
      ) },
    { key: "created", header: "Created", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (c) => formatDateTime(c.created_at) },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right",
      render: (c) => canManage ? (
        <span className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" aria-label={`Edit ${c.name}`} onClick={() => setEditor({ mode: "edit", client: c })}
                  icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />} />
          <Button size="sm" variant="ghost" aria-label={`Delete ${c.name}`} onClick={() => setDeleting(c)}
                  icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />} />
        </span>
      ) : null },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Client Management</h2>
          <p className="mt-1 text-sm text-text-muted">
            Organisations you assess. Projects, assets, authorizations and findings all belong to a client.
          </p>
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={clients.reload} icon={<RefreshCw className={`h-3.5 w-3.5 ${clients.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>
            Refresh
          </Button>
          {canManage && (
            <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create" })} icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>
              Create Client
            </Button>
          )}
        </div>
      </div>

      <Card>
        <div className="flex flex-wrap items-center gap-3 px-5 py-3">
          <label className="flex min-w-0 flex-1 items-center gap-2 rounded-lg border border-border bg-surface-base px-2.5 py-1.5 text-xs sm:max-w-sm">
            <Search className="h-3.5 w-3.5 shrink-0 text-text-dim" aria-hidden="true" />
            <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} maxLength={100}
                   placeholder="Search name, industry, contact, phone, city, country" aria-label="Search loaded clients"
                   className="min-w-0 flex-1 bg-transparent text-text-main placeholder:text-text-dim focus:outline-none" />
            {query && (
              <button type="button" onClick={() => setQuery("")} aria-label="Clear search" className="rounded p-0.5 text-text-dim hover:text-text-main">
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </label>
          {clients.state.kind === "ready" && (
            <p className="text-xs text-text-muted" aria-live="polite">
              {query ? `${visible.length} of ${loaded.length} loaded clients match` : `${loaded.length} client${loaded.length === 1 ? "" : "s"}${pageFull || offset > 0 ? " on this page" : ""}`}
            </p>
          )}
        </div>

        <ResourceState state={clients.state} onRetry={clients.reload}
                       loading={<LoadingState>Loading clients…</LoadingState>}
                       isEmpty={(rows) => rows.length === 0}
                       empty={
                         <EmptyState icon={<Building2 className="h-6 w-6" aria-hidden="true" />} title={offset > 0 ? "No more clients" : "No clients yet"}
                                     action={offset > 0
                                       ? <Button size="sm" onClick={() => setOffset(0)}>Back to first page</Button>
                                       : canManage && <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create" })}>Create the first client</Button>}>
                           {offset > 0 ? "" : canManage ? "Create a client to start registering projects and assets." : "An administrator creates clients; you will see them here."}
                         </EmptyState>}>
          {() => visible.length === 0 ? (
            <EmptyState compact title="No clients match your search" action={<Button size="sm" variant="ghost" onClick={() => setQuery("")}>Clear search</Button>}>
              Search looks at the {loaded.length} clients loaded on this page.
            </EmptyState>
          ) : (
            <Table rows={visible} columns={columns} rowKey={(c) => c.id} caption="Clients" selectedKey={selectedId} onRowClick={(c) => onSelect(c.id)} />
          )}
        </ResourceState>

        {(pageFull || offset > 0) && clients.state.kind === "ready" && (
          <nav aria-label="Client pages" className="flex items-center justify-between border-t border-border px-5 py-3 text-xs text-text-muted">
            <span>{offset > 0 ? `Clients ${offset + 1}–${offset + loaded.length}` : `First ${MAX_CLIENT_PAGE} clients`} · the API reports no total</span>
            <span className="flex gap-2">
              <Button size="sm" variant="ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - MAX_CLIENT_PAGE))}>Previous</Button>
              <Button size="sm" variant="ghost" disabled={!pageFull} onClick={() => setOffset(offset + MAX_CLIENT_PAGE)}>Next</Button>
            </span>
          </nav>
        )}
      </Card>

      {selectedId && (
        <ClientDetailDrawer id={selectedId} version={version} canManage={canManage} onClose={() => onSelect(null)} onOpenProject={onOpenProject}
                            onEdit={(c) => setEditor({ mode: "edit", client: c })} onDelete={(c) => setDeleting(c)} />
      )}

      {editor && (
        <ClientFormDrawer editor={editor} onClose={() => setEditor(null)}
                          onSaved={(client, created) => { setEditor(null); afterChange(created ? `Client “${client.name}” created.` : `Client “${client.name}” updated.`); }} />
      )}

      <DeleteClientDialog client={deleting} onCancel={() => setDeleting(null)}
                         onDeleted={(c) => { setDeleting(null); if (selectedId === c.id) onSelect(null); afterChange(`Client “${c.name}” deleted.`); }} />
    </div>
  );
}

// --------------------------------------------------------------------------
// Detail drawer
// --------------------------------------------------------------------------
function ClientDetailDrawer({ id, version, canManage, onClose, onOpenProject, onEdit, onDelete }: {
  id: string; version: number; canManage: boolean; onClose: () => void; onOpenProject: (projectId: string) => void;
  onEdit: (c: Client) => void; onDelete: (c: Client) => void;
}) {
  const detail = useResource(`client:${id}:${version}`, (signal) => getClient(id, signal), { keepPreviousOnReload: true });
  const projects = useResource(`client-projects:${id}`, (signal) => listClientProjects(id, { limit: 200 }, signal), { keepPreviousOnReload: true });
  const { projectId, select } = useProject();
  const toast = useToast();
  const [creatingProject, setCreatingProject] = useState(false);
  const client = detail.data;
  return (
    <>
    {creatingProject && client && (
      <ProjectFormDrawer editor={{ mode: "create", clients: [client], clientId: client.id }} onClose={() => setCreatingProject(false)}
                         onSaved={(p) => { setCreatingProject(false); toast.success(`Project “${p.name}” created.`); projects.reload(); }} />
    )}
    <Drawer open onClose={onClose} title={client?.name ?? "Client"} description={client ? `Created ${formatDateTime(client.created_at)} · updated ${formatDateTime(client.updated_at)}` : undefined}
            footer={client && canManage ? (
              <>
                <Button size="sm" variant="ghost" onClick={() => onDelete(client)} icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />}>Delete</Button>
                <Button size="sm" variant="primary" onClick={() => onEdit(client)} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>
              </>
            ) : undefined}>
      <ResourceState state={detail.state} onRetry={detail.reload} compact>
        {(c) => (
          <div className="space-y-5 text-sm">
            <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-[8rem_1fr]">
              {([
                ["Status", <StatusBadge status={clientStatusLabel[c.status]} />],
                ["Description", c.description ? <span className="whitespace-pre-wrap">{c.description}</span> : "—"],
                ["Industry", c.industry ?? "—"],
                ["Website", <WebsiteLink url={c.website} />],
                ["Phone", c.phone ? <a className="font-mono text-primary hover:underline" href={`tel:${c.phone.replace(/[^0-9+]/g, "")}`}>{c.phone}</a> : "—"],
                ["City", c.city ?? "—"],
                ["Country", c.country ?? "—"],
                ["Contact", c.contact_name ?? "—"],
                ["E-mail", c.contact_email ? <a className="font-mono text-primary hover:underline" href={`mailto:${c.contact_email}`}>{c.contact_email}</a> : "—"],
                ["Notes", c.notes ? <span className="whitespace-pre-wrap">{c.notes}</span> : "—"],
                ["Id", <span className="font-mono text-text-dim">{c.id}</span>],
              ] as [string, ReactNode][]).map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-text-dim">{label}</dt>
                  <dd className="break-words text-text-main">{value}</dd>
                </div>
              ))}
            </dl>
            <section aria-labelledby="client-projects-title">
              <div className="flex items-center justify-between gap-3">
                <h3 id="client-projects-title" className="text-xs font-semibold text-text-main">Projects{projects.data ? ` (${projects.data.length})` : ""}</h3>
                {canManage && (
                  <Button size="sm" variant="secondary" onClick={() => setCreatingProject(true)} icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>New project</Button>
                )}
              </div>
              <ResourceState state={projects.state} onRetry={projects.reload} compact isEmpty={(rows) => rows.length === 0}
                             empty={<p className="mt-2 text-xs text-text-dim">No projects yet.{canManage ? " Use “New project” to add the first one." : ""}</p>}>
                {(rows) => (
                  <ul className="mt-2 divide-y divide-border rounded-lg border border-border">
                    {rows.map((p) => (
                      <li key={p.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                        <span className="min-w-0">
                          <span className="block truncate font-medium text-text-main">{p.name}</span>
                          <span className="text-[11px] text-text-dim">{projectStatusLabel[p.status]}</span>
                        </span>
                        <span className="flex items-center gap-1">
                          <StatusBadge status={projectStatusLabel[p.status]} />
                          {projectId === p.id
                            ? <span className="px-2 text-[11px] text-text-dim">current</span>
                            : <Button size="sm" variant="ghost" onClick={() => select(p.id)}>Set current</Button>}
                          <Button size="sm" variant="ghost" aria-label={`Open project ${p.name}`} onClick={() => onOpenProject(p.id)}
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
// Create / edit drawer
// --------------------------------------------------------------------------
function ClientFormDrawer({ editor, onClose, onSaved }: {
  editor: NonNullable<Editor>; onClose: () => void; onSaved: (client: Client, created: boolean) => void;
}) {
  const toast = useToast();
  const original = editor.mode === "edit" ? editor.client : null;
  const [values, setValues] = useState<ClientFormValues>(original ? formFromClient(original) : EMPTY_CLIENT_FORM);
  const [errors, setErrors] = useState<ClientFormErrors>({});
  const [banner, setBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (key: ClientTextKey) => (e: { target: { value: string } }) => {
    setValues((v) => ({ ...v, [key]: e.target.value }));
    if (errors[key]) setErrors((er) => ({ ...er, [key]: undefined }));
  };

  // Focus the first field once the dialog is open.
  useEffect(() => {
    const t = setTimeout(() => document.querySelector<HTMLInputElement>("#client-form input")?.focus(), 50);
    return () => clearTimeout(t);
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const clientErrors = validateClientForm(values);
    setErrors(clientErrors);
    setBanner(null);
    if (Object.keys(clientErrors).length) return;
    setBusy(true);
    try {
      if (original) {
        const body = toUpdateBody(original, values);
        if (Object.keys(body).length === 0) { toast.info("No changes to save."); onClose(); return; }
        onSaved(await updateClient(original.id, body), false);
      } else {
        onSaved(await createClient(toCreateBody(values)), true);
      }
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.isValidation && Object.keys(error.fieldErrors).length) setErrors(error.fieldErrors as ClientFormErrors);
        if (error.status === 409) setErrors({ name: clientErrorMessage(409, error.detail, original ? "update" : "create") });
        else setBanner(clientErrorMessage(error.status, error.detail, original ? "update" : "create"));
      } else setBanner("Unexpected error. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  const field = (key: ClientTextKey, label: string, props: { required?: boolean; hint?: string; type?: string; multiline?: boolean; autoComplete?: string; placeholder?: string; inputMode?: "tel" | "url" }) => (
    <FormField label={label} required={props.required} hint={props.hint} error={errors[key]}>
      {(control) => props.multiline
        ? <Textarea {...control} value={values[key]} onChange={set(key)} maxLength={CLIENT_LIMITS[key]} rows={4} disabled={busy} />
        : <Input {...control} type={props.type ?? "text"} value={values[key]} onChange={set(key)} placeholder={props.placeholder}
                 inputMode={props.inputMode} maxLength={CLIENT_LIMITS[key]} autoComplete={props.autoComplete ?? "off"} disabled={busy} />}
    </FormField>
  );

  return (
    <Drawer open onClose={onClose} closeDisabled={busy}
            title={original ? `Edit ${original.name}` : "Create client"}
            description={original ? "Only the fields you change are sent to the server." : "Name is required and must be unique."}
            footer={
              <>
                <Button size="sm" variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
                <Button size="sm" variant="primary" type="submit" form="client-form" disabled={busy}>
                  {busy ? "Saving…" : original ? "Save changes" : "Create client"}
                </Button>
              </>
            }>
      <form id="client-form" onSubmit={submit} noValidate className="space-y-4">
        {banner && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{banner}</p>}
        {field("name", "Client name", { required: true, hint: "Unique across all clients (case-insensitive)." })}
        <FormField label="Status" required error={errors.status}>
          {(control) => (
            <Select<ClientStatus> {...control} value={values.status} options={STATUS_OPTIONS} disabled={busy}
                                  onChange={(v) => { if (v) setValues((cur) => ({ ...cur, status: v })); }} />
          )}
        </FormField>
        {field("description", "Description", { multiline: true, hint: "What the organisation does; may appear in reports." })}
        {field("industry", "Industry", {})}
        {field("website", "Website", { type: "url", inputMode: "url", placeholder: "https://example.com", autoComplete: "url" })}
        {field("phone", "Phone", { type: "tel", inputMode: "tel", placeholder: "+91 11 4000 1234", autoComplete: "tel" })}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          {field("city", "City", { autoComplete: "address-level2" })}
          {field("country", "Country", { autoComplete: "country-name" })}
        </div>
        {field("contact_name", "Contact person", { autoComplete: "name" })}
        {field("contact_email", "Contact e-mail", { type: "email", autoComplete: "email" })}
        {field("notes", "Notes", { multiline: true, hint: "Internal notes; never shown to the client." })}
      </form>
    </Drawer>
  );
}

// --------------------------------------------------------------------------
// Delete confirmation
// --------------------------------------------------------------------------
function DeleteClientDialog({ client, onCancel, onDeleted }: { client: Client | null; onCancel: () => void; onDeleted: (c: Client) => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState<string | null>(null);

  const confirm = async () => {
    if (!client || busy) return;
    setBusy(true);
    setConflict(null);
    try {
      await deleteClient(client.id);
      onDeleted(client);
    } catch (error) {
      const status = error instanceof ApiError ? error.status : null;
      const detail = error instanceof ApiError ? error.detail : null;
      const message = clientErrorMessage(status, detail, "delete");
      if (status === 409) setConflict(message);            // keep the dialog open: the user must read this
      else { toast.error(message); if (status === 404) onDeleted(client); else onCancel(); }
    } finally {
      setBusy(false);
    }
  };

  return (
    <ConfirmDialog open={client !== null} title={client ? `Delete ${client.name}?` : "Delete client"} tone="danger"
                   confirmLabel="Delete client" busy={busy} requireText={client?.name}
                   onConfirm={confirm} onCancel={() => { setConflict(null); onCancel(); }}>
      <p>This removes the client record. Clients that still own projects cannot be deleted; the server refuses rather than cascading.</p>
      {client?.contact_email && <p className="mt-2 flex items-center gap-1.5 text-text-dim"><Mail className="h-3 w-3" aria-hidden="true" />{client.contact_email}</p>}
      {client?.contact_name && <p className="mt-1 flex items-center gap-1.5 text-text-dim"><UserRound className="h-3 w-3" aria-hidden="true" />{client.contact_name}</p>}
      {conflict && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">{conflict}</p>}
    </ConfirmDialog>
  );
}
