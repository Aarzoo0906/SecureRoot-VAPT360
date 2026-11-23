/**
 * Organisations (Super Admin): every tenant with its aggregate counts
 * (GET /platform/organizations). Create, edit name/contact, suspend or
 * reactivate (typed confirmation), list its users, and invite its
 * Organisation Admin. Counts only: no tenant findings or assets are shown.
 */
import { Building, Pencil, Plus, UserPlus, Users } from "lucide-react";
import { useState, type FormEvent } from "react";
import { DevLinkBox, PageHeader, Pill } from "../components/admin/AdminUi";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input } from "../components/ui/FormField";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table } from "../components/ui/Table";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError, type FieldErrors } from "../services/api";
import type { InvitationCreated } from "../services/organization";
import {
  createPlatformOrganization, inviteOrganizationAdmin, listPlatformOrganizations, listPlatformOrganizationUsers,
  updatePlatformOrganization, type PlatformOrganization,
} from "../services/platform";
import { formatDateTime } from "../utils/findings";
import { adminErrorMessage, emailError, slugError, suggestSlug } from "../utils/organization";
import { roleLabel } from "../utils/roles";

export function PlatformOrganizationsPage() {
  const toast = useToast();
  const orgs = useResource("platform-orgs", (signal) => listPlatformOrganizations(signal));
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<PlatformOrganization | null>(null);
  const [statusTarget, setStatusTarget] = useState<PlatformOrganization | null>(null);
  const [usersOf, setUsersOf] = useState<PlatformOrganization | null>(null);
  const [inviteTo, setInviteTo] = useState<PlatformOrganization | null>(null);
  const [busy, setBusy] = useState(false);

  const merge = (id: string, patch: Partial<PlatformOrganization>) =>
    orgs.setData((rows) => rows.map((r) => (r.id === id ? { ...r, ...patch } : r)));

  const toggleStatus = async () => {
    if (!statusTarget) return;
    const next = statusTarget.status === "active" ? "suspended" : "active";
    setBusy(true);
    try {
      const updated = await updatePlatformOrganization(statusTarget.id, { status: next });
      merge(updated.id, updated);
      toast.success(next === "suspended" ? "Organisation suspended" : "Organisation reactivated", updated.name);
      setStatusTarget(null);
    } catch (err) {
      toast.error("Not changed", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const suspending = statusTarget?.status === "active";
  return (
    <div className="space-y-4">
      <PageHeader title="Organisations" description="Tenants on the platform with aggregate counts. Their data stays private to them."
                  action={<Button variant="primary" size="sm" onClick={() => setCreating(true)} icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>New organisation</Button>} />
      <Card>
        <ResourceState state={orgs.state} onRetry={orgs.reload} isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState icon={<Building className="h-6 w-6" aria-hidden="true" />}>No organisations yet. Create the first one.</EmptyState>}>
          {(rows) => (
            <Table rows={[...rows].sort((a, b) => a.name.localeCompare(b.name))} rowKey={(r) => r.id} caption="Organisations" columns={[
              { key: "name", header: "Organisation", render: (r) => (
                <span className="block min-w-0">
                  <span className="block truncate font-medium text-text-main">{r.name}</span>
                  <span className="block truncate font-mono text-[11px] text-text-dim">{r.slug}{r.contact_email ? ` · ${r.contact_email}` : ""}</span>
                </span>
              ) },
              { key: "status", header: "Status", render: (r) => <Pill tone={r.status === "active" ? "success" : "warning"}>{r.status === "active" ? "Active" : "Suspended"}</Pill> },
              { key: "users", header: "Users", align: "right", render: (r) => <span title={`${r.stats.active_users} active`}>{r.stats.users}</span> },
              { key: "clients", header: "Clients", align: "right", hideBelow: "lg", render: (r) => r.stats.clients },
              { key: "projects", header: "Projects", align: "right", hideBelow: "md", render: (r) => r.stats.projects },
              { key: "scans", header: "Scan jobs", align: "right", hideBelow: "lg", render: (r) => r.stats.scan_jobs },
              { key: "findings", header: "Open findings", align: "right", hideBelow: "md", render: (r) => r.stats.open_findings },
              { key: "created", header: "Created", hideBelow: "xl", render: (r) => formatDateTime(r.created_at) },
              { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => (
                <div className="flex flex-wrap justify-end gap-1">
                  <Button size="sm" variant="ghost" onClick={() => setUsersOf(r)} aria-label={`Users of ${r.name}`} icon={<Users className="h-3.5 w-3.5" aria-hidden="true" />}>Users</Button>
                  <Button size="sm" variant="ghost" onClick={() => setInviteTo(r)} aria-label={`Invite admin to ${r.name}`} icon={<UserPlus className="h-3.5 w-3.5" aria-hidden="true" />}>Invite admin</Button>
                  <Button size="sm" variant="ghost" onClick={() => setEditing(r)} aria-label={`Edit ${r.name}`} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>
                  <Button size="sm" variant="ghost" onClick={() => setStatusTarget(r)}>{r.status === "active" ? "Suspend" : "Reactivate"}</Button>
                </div>
              ) },
            ]} />
          )}
        </ResourceState>
      </Card>

      <ConfirmDialog open={statusTarget !== null} busy={busy} onCancel={() => setStatusTarget(null)} onConfirm={toggleStatus}
                     tone={suspending ? "danger" : "default"} requireText={statusTarget?.slug}
                     title={suspending ? `Suspend ${statusTarget?.name ?? ""}?` : `Reactivate ${statusTarget?.name ?? ""}?`}
                     confirmLabel={suspending ? "Suspend" : "Reactivate"}>
        {suspending
          ? "Its users can no longer sign in and their sessions end. Data is kept and becomes available again on reactivation."
          : "Its users can sign in again."}
      </ConfirmDialog>

      <CreateOrganizationDrawer open={creating} onClose={() => setCreating(false)} onCreated={() => { setCreating(false); orgs.reload(); }} />
      <EditOrganizationDrawer org={editing} onClose={() => setEditing(null)} onSaved={(id, patch) => { merge(id, patch); setEditing(null); }} />
      <OrganizationUsersDrawer org={usersOf} onClose={() => setUsersOf(null)} />
      <InviteAdminDrawer org={inviteTo} onClose={() => setInviteTo(null)} />
    </div>
  );
}

function CreateOrganizationDrawer({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [contact, setContact] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [busy, setBusy] = useState(false);
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) { setName(""); setSlug(""); setSlugTouched(false); setContact(""); setErrors({}); }
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const next: FieldErrors = {};
    if (!name.trim()) next.name = "Enter the organisation name.";
    const s = slugError(slug);
    if (s) next.slug = s;
    if (contact.trim()) { const e = emailError(contact); if (e) next.contact_email = e; }
    setErrors(next);
    if (Object.keys(next).length) return;
    setBusy(true);
    try {
      const created = await createPlatformOrganization({ name: name.trim(), slug: slug.trim(), ...(contact.trim() ? { contact_email: contact.trim() } : {}) });
      toast.success("Organisation created", `${created.name}. Invite its Organisation Admin next.`);
      onCreated();
    } catch (err) {
      if (err instanceof ApiError && err.isValidation) setErrors(err.fieldErrors);
      else toast.error("Not created", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open={open} onClose={onClose} closeDisabled={busy} title="New organisation" description="A tenant with its own users, clients and projects."
            footer={<>
              <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="create-org-form" disabled={busy}>{busy ? "Creating…" : "Create"}</Button>
            </>}>
      <form id="create-org-form" onSubmit={submit} className="space-y-4" noValidate>
        <FormField label="Name" required error={errors.name}>
          {(field) => <Input {...field} value={name} maxLength={200}
                             onChange={(e) => { setName(e.target.value); if (!slugTouched) setSlug(suggestSlug(e.target.value)); }} />}
        </FormField>
        <FormField label="Slug" required error={errors.slug} hint="Lowercase letters, digits and hyphens. Cannot be changed later.">
          {(field) => <Input {...field} value={slug} maxLength={63} className="font-mono"
                             onChange={(e) => { setSlug(e.target.value.toLowerCase()); setSlugTouched(true); }} />}
        </FormField>
        <FormField label="Contact e-mail" error={errors.contact_email}>
          {(field) => <Input {...field} type="email" value={contact} maxLength={255} onChange={(e) => setContact(e.target.value)} />}
        </FormField>
      </form>
    </Drawer>
  );
}

function EditOrganizationDrawer({ org, onClose, onSaved }:
  { org: PlatformOrganization | null; onClose: () => void; onSaved: (id: string, patch: Partial<PlatformOrganization>) => void }) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [contact, setContact] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [busy, setBusy] = useState(false);
  const [prevId, setPrevId] = useState<string | null>(null);
  if ((org?.id ?? null) !== prevId) {
    setPrevId(org?.id ?? null);
    if (org) { setName(org.name); setContact(org.contact_email ?? ""); setErrors({}); }
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!org) return;
    const next: FieldErrors = {};
    if (!name.trim()) next.name = "Enter the organisation name.";
    if (contact.trim()) { const e = emailError(contact); if (e) next.contact_email = e; }
    setErrors(next);
    if (Object.keys(next).length) return;
    setBusy(true);
    try {
      const updated = await updatePlatformOrganization(org.id, { name: name.trim(), contact_email: contact.trim() || null });
      toast.success("Organisation updated", updated.name);
      onSaved(updated.id, updated);
    } catch (err) {
      if (err instanceof ApiError && err.isValidation) setErrors(err.fieldErrors);
      else toast.error("Not saved", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open={org !== null} onClose={onClose} closeDisabled={busy} title={`Edit ${org?.name ?? "organisation"}`} description="Name and contact e-mail"
            footer={<>
              <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="edit-org-form" disabled={busy}>{busy ? "Saving…" : "Save"}</Button>
            </>}>
      <form id="edit-org-form" onSubmit={submit} className="space-y-4" noValidate>
        <FormField label="Name" required error={errors.name}>
          {(field) => <Input {...field} value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />}
        </FormField>
        <FormField label="Contact e-mail" error={errors.contact_email} hint="Leave empty to remove it.">
          {(field) => <Input {...field} type="email" value={contact} maxLength={255} onChange={(e) => setContact(e.target.value)} />}
        </FormField>
      </form>
    </Drawer>
  );
}

function OrganizationUsersDrawer({ org, onClose }: { org: PlatformOrganization | null; onClose: () => void }) {
  const users = useResource(`platform-org-users:${org?.id ?? ""}`, (signal) => listPlatformOrganizationUsers(org?.id ?? "", signal), { enabled: Boolean(org) });
  return (
    <Drawer open={org !== null} onClose={onClose} size="lg" title={`Users of ${org?.name ?? ""}`} description="Accounts only; no tenant data.">
      {org && (
        <ResourceState state={users.state} onRetry={users.reload} compact isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState compact>No users yet. Invite the Organisation Admin.</EmptyState>}>
          {(rows) => (
            <Table rows={rows} rowKey={(r) => r.id} caption="Users" dense columns={[
              { key: "name", header: "User", render: (r) => (
                <span className="block min-w-0"><span className="block truncate text-text-main">{r.full_name}</span><span className="block truncate text-[11px] text-text-dim">{r.email}</span></span>
              ) },
              { key: "role", header: "Role", render: (r) => roleLabel(r.role) },
              { key: "status", header: "Status", render: (r) => <Pill tone={r.is_active ? "success" : "info"}>{r.is_active ? "Active" : "Inactive"}</Pill> },
              { key: "created", header: "Joined", hideBelow: "md", render: (r) => formatDateTime(r.created_at) },
            ]} />
          )}
        </ResourceState>
      )}
    </Drawer>
  );
}

function InviteAdminDrawer({ org, onClose }: { org: PlatformOrganization | null; onClose: () => void }) {
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<InvitationCreated | null>(null);
  const [prevId, setPrevId] = useState<string | null>(null);
  if ((org?.id ?? null) !== prevId) {
    setPrevId(org?.id ?? null);
    setEmail(""); setError(null); setResult(null);
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!org) return;
    const problem = emailError(email);
    setError(problem);
    if (problem) return;
    setBusy(true);
    try {
      const created = await inviteOrganizationAdmin(org.id, email.trim());
      setResult(created);
      if (created.emailed) toast.success("Invitation e-mailed", created.invitation.email);
      else toast.info("Invitation created", created.dev_invite_url ? "Copy the development link and send it manually." : "It was not e-mailed.");
    } catch (err) {
      if (err instanceof ApiError && err.isValidation) setError(err.fieldErrors.email ?? err.message);
      else toast.error("Invitation not sent", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open={org !== null} onClose={onClose} closeDisabled={busy} title={`Invite Organisation Admin`} description={org?.name}
            footer={result ? <Button variant="primary" onClick={onClose}>Done</Button> : <>
              <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="invite-admin-form" disabled={busy}>{busy ? "Sending…" : "Send invitation"}</Button>
            </>}>
      {result ? (
        <div className="space-y-4 text-xs">
          <p className="text-text-main">Invitation created for <strong>{result.invitation.email}</strong> as {roleLabel(result.invitation.role)}. {result.emailed ? "It has been e-mailed." : "It was not e-mailed."}</p>
          {result.dev_invite_url && (
            <DevLinkBox title="Development only — copy and send manually" url={result.dev_invite_url}
                        note="No mail server is configured, so the backend returned the invitation link. Send it over a trusted channel; it works once." />
          )}
          <p className="text-text-dim">Expires {formatDateTime(result.invitation.expires_at)}.</p>
        </div>
      ) : (
        <form id="invite-admin-form" onSubmit={submit} className="space-y-4" noValidate>
          <FormField label="E-mail" required error={error} hint="The person becomes this organisation's Organisation Admin.">
            {(field) => <Input {...field} type="email" autoComplete="off" value={email} maxLength={255} onChange={(e) => setEmail(e.target.value)} />}
          </FormField>
        </form>
      )}
    </Drawer>
  );
}
