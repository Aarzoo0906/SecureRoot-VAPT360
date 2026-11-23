/**
 * Users & Invitations (Organisation Admin).
 *
 * - Users: GET /organization/users; role change and activate/deactivate go
 *   through a confirmation and PATCH /organization/users/{id}. The backend
 *   refuses self-demotion and self-deactivation (409); the UI disables them.
 * - Invitations: GET /organization/invitations with status badges; invite
 *   (POST) from a drawer; revoke an open invitation (POST …/revoke).
 * - In development without a mail server the backend returns the invite
 *   link; it is shown once in a "Development only" box to copy and send.
 */
import { Ban, RotateCcw, UserPlus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { DevLinkBox, PageHeader, Pill, type PillTone } from "../components/admin/AdminUi";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input, Select } from "../components/ui/FormField";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import type { UserRole } from "../services/auth";
import {
  createInvitation, listInvitations, listOrganizationUsers, revokeInvitation, updateOrganizationUser,
  type Invitation, type InvitationCreated, type OrgUser,
} from "../services/organization";
import { formatDateTime } from "../utils/findings";
import { adminErrorMessage, canRevokeInvitation, emailError, invitationBadge, type InvitationBadge } from "../utils/organization";
import { ROLE_LABELS, roleLabel } from "../utils/roles";

const ROLE_OPTIONS: { value: UserRole; label: string }[] = [
  { value: "admin", label: ROLE_LABELS.admin },
  { value: "analyst", label: ROLE_LABELS.analyst },
  { value: "viewer", label: ROLE_LABELS.viewer },
];
const BADGE_TONE: Record<InvitationBadge, PillTone> = { Pending: "primary", Accepted: "success", Revoked: "danger", Expired: "warning" };

type PendingChange =
  | { kind: "role"; user: OrgUser; role: UserRole }
  | { kind: "active"; user: OrgUser; active: boolean };

export function OrganizationUsersPage() {
  const { user: me } = useAuth();
  const toast = useToast();
  const users = useResource("org-users", (signal) => listOrganizationUsers(signal));
  const invitations = useResource("org-invitations", (signal) => listInvitations(signal));
  const [pending, setPending] = useState<PendingChange | null>(null);
  const [revoking, setRevoking] = useState<Invitation | null>(null);
  const [busy, setBusy] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);

  const applyChange = async () => {
    if (!pending) return;
    setBusy(true);
    try {
      const updated = await updateOrganizationUser(pending.user.id,
        pending.kind === "role" ? { role: pending.role } : { is_active: pending.active });
      users.setData((rows) => rows.map((r) => (r.id === updated.id ? updated : r)));
      toast.success(pending.kind === "role" ? `Role changed to ${roleLabel(updated.role)}` : updated.is_active ? "User activated" : "User deactivated", updated.email);
      setPending(null);
    } catch (err) {
      toast.error("Not changed", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const applyRevoke = async () => {
    if (!revoking) return;
    setBusy(true);
    try {
      const updated = await revokeInvitation(revoking.id);
      invitations.setData((rows) => rows.map((r) => (r.id === updated.id ? updated : r)));
      toast.success("Invitation revoked", updated.email);
      setRevoking(null);
    } catch (err) {
      toast.error("Not revoked", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader title="Users & Invitations" description="People in your organisation, their roles, and pending invitations."
                  action={<Button variant="primary" size="sm" onClick={() => setInviteOpen(true)} icon={<UserPlus className="h-3.5 w-3.5" aria-hidden="true" />}>Invite user</Button>} />

      <Card>
        <CardHeader title="Users" description="Role changes and deactivation take effect at the user's next request." />
        <ResourceState state={users.state} onRetry={users.reload} isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState>No users yet.</EmptyState>}>
          {(rows) => (
            <Table rows={rows} rowKey={(r) => r.id} caption="Organisation users" columns={[
              { key: "name", header: "User", render: (r) => (
                <span className="block min-w-0">
                  <span className="block truncate font-medium text-text-main">{r.full_name}{r.id === me?.id && <span className="ml-1 text-text-dim">(you)</span>}</span>
                  <span className="block truncate text-[11px] text-text-dim">{r.email}</span>
                </span>
              ) },
              { key: "role", header: "Role", render: (r) => {
                const editable = r.id !== me?.id && r.role !== "super_admin";
                return editable ? (
                  <Select<UserRole> aria-label={`Role for ${r.email}`} value={r.role as UserRole} options={ROLE_OPTIONS} disabled={busy}
                                    className="w-auto min-w-[10rem]"
                                    onChange={(v) => { if (v && v !== r.role) setPending({ kind: "role", user: r, role: v }); }} />
                ) : <span className="text-text-main">{roleLabel(r.role)}</span>;
              } },
              { key: "status", header: "Status", render: (r) => <Pill tone={r.is_active ? "success" : "info"}>{r.is_active ? "Active" : "Inactive"}</Pill> },
              { key: "created", header: "Joined", hideBelow: "md", render: (r) => formatDateTime(r.created_at) },
              { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => r.id === me?.id ? null : (
                <Button size="sm" variant="ghost" disabled={busy}
                        onClick={() => setPending({ kind: "active", user: r, active: !r.is_active })}
                        icon={r.is_active ? <Ban className="h-3.5 w-3.5" aria-hidden="true" /> : <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}>
                  {r.is_active ? "Deactivate" : "Activate"}
                </Button>
              ) },
            ]} />
          )}
        </ResourceState>
      </Card>

      <Card>
        <CardHeader title="Invitations" description="Invitation links work once and expire. Revoking stops an unused link from working." />
        <ResourceState state={invitations.state} onRetry={invitations.reload} isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState>No invitations sent yet.</EmptyState>}>
          {(rows) => (
            <Table rows={[...rows].sort((a, b) => b.created_at.localeCompare(a.created_at))} rowKey={(r) => r.id} caption="Invitations" columns={[
              { key: "email", header: "E-mail", render: (r) => <span className="break-all text-text-main">{r.email}</span> },
              { key: "role", header: "Role", render: (r) => roleLabel(r.role) },
              { key: "status", header: "Status", render: (r) => { const b = invitationBadge(r.status); return <Pill tone={BADGE_TONE[b]}>{b}</Pill>; } },
              { key: "created", header: "Sent", hideBelow: "md", render: (r) => formatDateTime(r.created_at) },
              { key: "expires", header: "Expires", hideBelow: "lg", render: (r) => formatDateTime(r.expires_at) },
              { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => canRevokeInvitation(r.status) ? (
                <Button size="sm" variant="ghost" disabled={busy} onClick={() => setRevoking(r)}>Revoke</Button>
              ) : null },
            ]} />
          )}
        </ResourceState>
      </Card>

      <ConfirmDialog open={pending !== null} busy={busy} onCancel={() => setPending(null)} onConfirm={applyChange}
                     tone={pending?.kind === "active" && !pending.active ? "danger" : "default"}
                     title={pending?.kind === "role" ? "Change role?" : pending?.kind === "active" && !pending.active ? "Deactivate user?" : "Activate user?"}
                     confirmLabel={pending?.kind === "role" ? "Change role" : pending?.kind === "active" && !pending.active ? "Deactivate" : "Activate"}>
        {pending?.kind === "role" && <>{pending.user.email} will become <strong>{roleLabel(pending.role)}</strong> ({roleLabel(pending.user.role)} now).</>}
        {pending?.kind === "active" && (pending.active
          ? <>{pending.user.email} will be able to sign in again.</>
          : <>{pending.user.email} will be signed out and unable to sign in until reactivated.</>)}
      </ConfirmDialog>

      <ConfirmDialog open={revoking !== null} busy={busy} tone="danger" title="Revoke invitation?" confirmLabel="Revoke"
                     onCancel={() => setRevoking(null)} onConfirm={applyRevoke}>
        The invitation link sent to {revoking?.email} will stop working.
      </ConfirmDialog>

      <InviteDrawer open={inviteOpen} onClose={() => setInviteOpen(false)}
                    onCreated={(created) => invitations.setData((rows) => [created.invitation, ...rows.filter((r) => r.id !== created.invitation.id)])} />
    </div>
  );
}

function InviteDrawer({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (c: InvitationCreated) => void }) {
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<UserRole>("analyst");
  const [errors, setErrors] = useState<{ email?: string; role?: string }>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<InvitationCreated | null>(null);
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) { setEmail(""); setRole("analyst"); setErrors({}); setResult(null); }
  }

  const close = () => { setResult(null); onClose(); };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const problem = emailError(email);
    setErrors({ email: problem ?? undefined });
    if (problem) return;
    setBusy(true);
    try {
      const created = await createInvitation(email.trim(), role);
      onCreated(created);
      setResult(created);
      if (created.emailed) toast.success("Invitation e-mailed", created.invitation.email);
      else toast.info("Invitation created", created.dev_invite_url ? "Copy the development link and send it manually." : "It was not e-mailed.");
    } catch (err) {
      if (err instanceof ApiError && err.isValidation) setErrors({ email: err.fieldErrors.email, role: err.fieldErrors.role });
      else toast.error("Invitation not sent", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open={open} onClose={close} closeDisabled={busy} title="Invite user" description="They receive a one-time link to create their account."
            footer={result ? <Button variant="primary" onClick={close}>Done</Button> : <>
              <Button variant="ghost" onClick={close} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="invite-form" disabled={busy}>{busy ? "Sending…" : "Send invitation"}</Button>
            </>}>
      {result ? (
        <div className="space-y-4 text-xs">
          <p className="text-text-main">
            Invitation created for <strong>{result.invitation.email}</strong> as {roleLabel(result.invitation.role)}.
            {" "}{result.emailed ? "It has been e-mailed." : "It was not e-mailed."}
          </p>
          {result.dev_invite_url && (
            <DevLinkBox title="Development only — copy and send manually" url={result.dev_invite_url}
                        note="No mail server is configured, so the backend returned the invitation link. Send it to the person over a trusted channel; it works once." />
          )}
          <p className="text-text-dim">Expires {formatDateTime(result.invitation.expires_at)}.</p>
        </div>
      ) : (
        <form id="invite-form" onSubmit={submit} className="space-y-4" noValidate>
          <FormField label="E-mail" required error={errors.email}>
            {(field) => <Input {...field} type="email" autoComplete="off" value={email} maxLength={255} onChange={(e) => setEmail(e.target.value)} />}
          </FormField>
          <FormField label="Role" required error={errors.role} hint="Organisation Admins can manage users, invitations and organisation settings.">
            {(field) => <Select<UserRole> {...field} value={role} options={ROLE_OPTIONS} onChange={(v) => { if (v) setRole(v); }} />}
          </FormField>
        </form>
      )}
    </Drawer>
  );
}
