/**
 * Topbar control showing the current project and letting analysts/admins
 * pick another one from the clients they can see. Reads only:
 * GET /clients → GET /clients/{id}/projects. Viewers see the chip without a
 * picker because the backend refuses them the client list (403).
 *
 * This is the project-selection foundation; the Clients and Projects pages
 * (Days 16–17) will also offer "Open in context" actions that call
 * `useProject().select(id)`.
 */
import { ChevronDown, FolderKanban, X } from "lucide-react";
import { useState } from "react";
import { useProject } from "../../hooks/useProject";
import { useResource } from "../../hooks/useResource";
import { listClientProjects, listClients, projectStatusLabel, type Client, type Project } from "../../services/clients";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Select } from "../ui/FormField";
import { EmptyState, ResourceState } from "../ui/States";
import { StatusBadge } from "../ui/StatusBadge";

export function ProjectSwitcher() {
  const { project, state, errorMessage, select, canBrowse } = useProject();
  const [open, setOpen] = useState(false);

  const label =
    state === "loading" ? "Loading project…" : state === "error" ? "Project unavailable" : project ? project.name : "All projects";

  return (
    <>
      <button
        type="button"
        onClick={() => canBrowse && setOpen(true)}
        disabled={!canBrowse}
        title={canBrowse ? "Choose the project to work in" : errorMessage ?? "Project selection needs the analyst or admin role"}
        aria-haspopup="dialog"
        aria-expanded={open}
        className="flex max-w-[14rem] items-center gap-2 rounded-lg border border-border bg-surface-card px-2.5 py-1.5 text-xs text-text-main hover:border-primary/60 disabled:cursor-default disabled:hover:border-border"
      >
        <FolderKanban className="h-4 w-4 shrink-0 text-text-dim" aria-hidden="true" />
        <span className="hidden min-w-0 truncate sm:block">{label}</span>
        {canBrowse && <ChevronDown className="hidden h-3.5 w-3.5 shrink-0 text-text-dim sm:block" aria-hidden="true" />}
      </button>
      {canBrowse && (
        <Drawer open={open} onClose={() => setOpen(false)} title="Choose a project"
                description="Assets, authorizations, scans and findings are scoped to the project you pick here.">
          <ProjectPicker currentId={project?.id ?? null} onPick={(id) => { select(id); setOpen(false); }} />
        </Drawer>
      )}
    </>
  );
}

function ProjectPicker({ currentId, onPick }: { currentId: string | null; onPick: (id: string | null) => void }) {
  const clients = useResource("clients", (signal) => listClients({ limit: 200 }, signal));
  const [clientId, setClientId] = useState<string>("");

  return (
    <div className="space-y-4">
      <ResourceState state={clients.state} onRetry={clients.reload} compact
                     isEmpty={(rows) => rows.length === 0}
                     empty={<EmptyState compact title="No clients yet">Create a client first (Day 16); projects live under clients.</EmptyState>}>
        {(rows: Client[]) => (
          <FormField label="Client" hint="Projects are listed for the selected client.">
            {(field) => (
              <Select {...field} value={clientId} onChange={(v) => setClientId(v)} placeholder="Select a client…"
                      options={rows.map((c) => ({ value: c.id, label: c.name }))} />
            )}
          </FormField>
        )}
      </ResourceState>
      {clientId && <ProjectList clientId={clientId} currentId={currentId} onPick={onPick} />}
      {currentId && (
        <Button size="sm" variant="ghost" onClick={() => onPick(null)} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>
          Clear selection (all projects)
        </Button>
      )}
    </div>
  );
}

function ProjectList({ clientId, currentId, onPick }: { clientId: string; currentId: string | null; onPick: (id: string) => void }) {
  const projects = useResource(`client-projects:${clientId}`, (signal) => listClientProjects(clientId, { limit: 200 }, signal));
  return (
    <ResourceState state={projects.state} onRetry={projects.reload} compact
                   isEmpty={(rows) => rows.length === 0}
                   empty={<EmptyState compact title="No projects for this client">Projects are created from the client's page (Day 17).</EmptyState>}>
      {(rows: Project[]) => (
        <ul className="divide-y divide-border rounded-lg border border-border" aria-label="Projects">
          {rows.map((p) => {
            const active = p.id === currentId;
            return (
              <li key={p.id}>
                <button type="button" onClick={() => onPick(p.id)} aria-current={active ? "true" : undefined}
                        className={`flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-xs hover:bg-surface-raised/60 ${active ? "bg-primary/10" : ""}`}>
                  <span className="min-w-0">
                    <span className="block truncate font-medium text-text-main">{p.name}</span>
                    {p.description && <span className="block truncate text-[11px] text-text-dim">{p.description}</span>}
                  </span>
                  <StatusBadge status={projectStatusLabel[p.status]} />
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </ResourceState>
  );
}
