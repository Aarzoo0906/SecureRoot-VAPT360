/**
 * Project team (Day 28 membership), shown to administrators in the project
 * drawer. Add, change role, remove; every change is audited server-side.
 * Hiding this panel for other roles is convenience only: the API refuses
 * non-admins.
 *
 * Two kinds of role meet here and are always labelled separately:
 * - platform role: the account's role everywhere (Administrator, Analyst, Viewer);
 * - project role: what the person may do inside THIS project (Analyst, Viewer).
 * A project role never exceeds the platform role, and administrators already
 * see every project, so they are never listed as people to add.
 */
import { UserPlus, Users } from "lucide-react";
import { useMemo, useState } from "react";
import { errorMessage, useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { addMember, changeMemberRole, listMembers, listUsers, removeMember, type MemberRole, type ProjectMember } from "../../services/projectMembers";
import {
  addMemberBlockedReason, addableUsers, allowedMemberRoles, defaultMemberRole, directoryOptionLabel, memberRoleDescription, memberRoleLabel,
  originNote, platformRoleLabel,
} from "../../utils/membership";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { controlClass } from "../ui/FormField";
import { ResourceState } from "../ui/States";

export function ProjectMembersPanel({ projectId, projectName }: { projectId: string; projectName: string }) {
  const toast = useToast();
  const members = useResource(`members:${projectId}`, (signal) => listMembers(projectId, signal));
  const users = useResource("user-directory", (signal) => listUsers(signal));
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState<MemberRole | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [removing, setRemoving] = useState<ProjectMember | null>(null);

  const candidates = useMemo(() => addableUsers(users.data ?? [], members.data ?? []), [users.data, members.data]);
  const selected = candidates.find((u) => u.id === userId) ?? null;
  const roles = selected ? allowedMemberRoles(selected.role) : [];
  const blocked = addMemberBlockedReason({ directoryReady: users.state.kind === "ready", candidates: candidates.length, selected, role, busy });

  /** Runs one change; true on success. Failures stay visible in the panel and as a toast. */
  const run = async (action: () => Promise<unknown>, ok: string): Promise<boolean> => {
    setBusy(true);
    setFailure(null);
    try {
      await action();
      toast.success(ok);
      members.reload();
      return true;
    } catch (err) {
      const message = errorMessage(err);
      setFailure(message);
      toast.error("Membership not changed", message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const pickUser = (id: string) => {
    setUserId(id);
    setFailure(null);
    const person = candidates.find((u) => u.id === id);
    setRole(person ? defaultMemberRole(person.role) : null);
  };

  const add = async () => {
    if (!selected || !role || blocked) return;
    const ok = await run(() => addMember(projectId, selected.id, role), `${selected.full_name} added as ${role}.`);
    if (ok) { setUserId(""); setRole(null); }
  };

  return (
    <section aria-labelledby={`members-${projectId}`} className="space-y-2">
      <h3 id={`members-${projectId}`} className="flex items-center gap-1.5 text-xs font-semibold text-text-main">
        <Users className="h-3.5 w-3.5" aria-hidden="true" /> Project team{members.data ? ` (${members.data.length})` : ""}
      </h3>
      <p className="text-[11px] text-text-dim">
        Analysts and viewers can open only the projects they are members of. Administrators see every project and are never listed here.
        The project role below can never give someone more than their platform role.
      </p>

      <ResourceState state={members.state} onRetry={members.reload} compact isEmpty={(rows) => rows.length === 0}
                     empty={<p className="rounded-lg border border-dashed border-border px-3 py-2 text-xs text-text-dim">No members yet, so only administrators can open this project. Add the first person below.</p>}>
        {(rows) => (
          <ul className="divide-y divide-border rounded-lg border border-border" aria-label="Project members">
            {rows.map((m) => (
              <li key={m.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                <span className="min-w-0">
                  <span className="flex items-center gap-1.5">
                    <span className="truncate font-medium text-text-main">{m.user_full_name}</span>
                    <span className={`rounded-full px-1.5 py-0.5 text-[10px] ring-1 ring-inset ${m.user_is_active
                      ? "bg-success/15 text-success-fg ring-success/40" : "bg-info/15 text-text-muted ring-info/40"}`}>
                      {m.user_is_active ? "Active" : "Inactive account"}
                    </span>
                  </span>
                  <span className="block truncate text-[11px] text-text-dim">{m.user_email} · platform role {platformRoleLabel[m.user_global_role]}</span>
                  {m.effective_role !== m.role && <span className="block text-[11px] text-warning-fg">Limited to viewer by the platform role.</span>}
                  {originNote(m) && <span className="block text-[11px] text-warning-fg">{originNote(m)}</span>}
                </span>
                <span className="flex shrink-0 items-center gap-1">
                  <label className="sr-only" htmlFor={`role-${m.id}`}>Project role of {m.user_email}</label>
                  <select id={`role-${m.id}`} value={m.role} disabled={busy}
                          onChange={(e) => void run(() => changeMemberRole(projectId, m.user_id, e.target.value as MemberRole), `${m.user_full_name} is now ${e.target.value}.`)}
                          className={`${controlClass} w-28`} title="Project role">
                    {allowedMemberRoles(m.user_global_role).map((r) => <option key={r} value={r}>{r === "analyst" ? "Analyst" : "Viewer"}</option>)}
                  </select>
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => setRemoving(m)} aria-label={`Remove ${m.user_email} from the project`}>Remove</Button>
                </span>
              </li>
            ))}
          </ul>
        )}
      </ResourceState>

      <div className="space-y-2 rounded-lg border border-border bg-surface-base/40 p-3">
        <p className="text-xs font-medium text-text-main">Add a person to this project</p>
        <div className="grid gap-2 sm:grid-cols-[1fr_12rem]">
          <label className="flex min-w-0 flex-col gap-1 text-[11px] text-text-dim">Person to add
            <select value={userId} onChange={(e) => pickUser(e.target.value)} className={`${controlClass} w-full`}
                    disabled={busy || users.state.kind !== "ready"} aria-describedby={`add-hint-${projectId}`}>
              <option value="">{users.state.kind === "loading" ? "Loading users…" : candidates.length ? "Select a person…" : "No one left to add"}</option>
              {candidates.map((u) => <option key={u.id} value={u.id}>{directoryOptionLabel(u)}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-text-dim">Project role
            <select value={role ?? ""} onChange={(e) => setRole((e.target.value || null) as MemberRole | null)} disabled={!selected || busy}
                    className={`${controlClass} w-full`}>
              {!selected && <option value="">Pick a person first</option>}
              {roles.map((r) => <option key={r} value={r}>{memberRoleLabel[r]}</option>)}
            </select>
          </label>
        </div>
        {selected && role && <p className="text-[11px] text-text-muted">{memberRoleDescription[role]}{selected.role === "viewer" ? " Viewer accounts can only be project viewers." : ""}</p>}
        {users.state.kind === "error" && <p role="alert" className="text-[11px] text-critical-fg">Could not load users: {users.state.message}</p>}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p id={`add-hint-${projectId}`} className="text-[11px] text-text-dim">{blocked ?? "Ready: the person can open this project as soon as you add them."}</p>
          <Button size="sm" variant="secondary" disabled={blocked !== null} onClick={() => void add()}
                  icon={<UserPlus className="h-3.5 w-3.5" aria-hidden="true" />}>{busy ? "Adding…" : "Add member"}</Button>
        </div>
        {failure && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-[11px] text-critical-fg">{failure}</p>}
      </div>

      <ConfirmDialog open={removing !== null} title={removing ? `Remove ${removing.user_email}?` : ""} tone="danger" confirmLabel="Remove member" busy={busy}
                     onConfirm={() => { const m = removing; setRemoving(null); if (m) void run(() => removeMember(projectId, m.user_id), `${m.user_full_name} removed from the project.`); }}
                     onCancel={() => setRemoving(null)}>
        <p>They lose access to <strong>{projectName}</strong> immediately: its assets, scans, findings, comments and reports. Jobs they already queued
          still run under the project's authorization; cancel them separately if needed. The change is recorded in the audit log.</p>
      </ConfirmDialog>
    </section>
  );
}
