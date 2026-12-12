/**
 * Team Members (Organisation Admin, 2026-11-26): employees and invitations in
 * one list.
 *
 * - Sources: GET /organization/users?limit=500 and GET /organization/invitations,
 *   merged by utils/teamMembers.ts into Active / Pending / Expired /
 *   Deactivated rows (accepted invitations are the account row; revoked and
 *   superseded ones are not listed). Deactivated accounts are hidden by
 *   default; the Status filter reveals them.
 * - Accounts: details drawer (components/team/MemberDetailsDrawer.tsx), role
 *   change and activate/deactivate after a confirmation, PATCH
 *   /organization/users/{id}; promotion to Organisation Admin needs a second
 *   acknowledgement and sends `confirm_admin: true`. The signed-in admin's own
 *   row has those actions disabled (the backend refuses them too, 409).
 * - Invitations: Invite Employee drawer (POST), Resend (pending or expired),
 *   Revoke (pending), each after a confirmation (hooks/useInvitationActions.ts).
 *   Without e-mail delivery in development the backend returns the link; the
 *   UI says no e-mail was sent and offers it as a development link to copy.
 * - The page is reached only by Organisation Admins (App.tsx canAccessPage
 *   shows "Not available for your role" otherwise).
 */
import { Search, UserPlus } from "lucide-react";
import { useMemo, useState } from "react";
import { PageHeader } from "../components/admin/AdminUi";
import { InvitationActionDialog, InvitationDevLink } from "../components/admin/InvitationsTable";
import { InviteEmployeeDrawer } from "../components/team/InviteEmployeeDrawer";
import { MemberChangeDialog, type MemberChange } from "../components/team/MemberChangeDialog";
import { MemberDetailsDrawer } from "../components/team/MemberDetailsDrawer";
import { TeamMembersTable, type AccountAction, type RowInvitationAction } from "../components/team/TeamMembersTable";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { FilterSelect, FormField, Input } from "../components/ui/FormField";
import { SkeletonRows } from "../components/ui/Skeleton";
import { EmptyState, ErrorState } from "../components/ui/States";
import { useAuth } from "../hooks/useAuth";
import { useInvitationActions } from "../hooks/useInvitationActions";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import {
  listInvitations, listOrganizationUsers, resendInvitation, revokeInvitation, updateOrganizationUser,
  type Invitation, type UserAdminUpdate,
} from "../services/organization";
import { mergeInvitation } from "../utils/invitations";
import { ROLE_LABELS, roleLabel, TENANT_ROLES } from "../utils/roles";
import {
  buildTeamRows, combineStates, DEFAULT_TEAM_FILTERS, emptyMessage, filtersActive, filterTeamRows, invitationsFor, NO_EMPLOYEES, ONLY_YOU,
  onlySelf, PROJECT_FILTER_OPTIONS, sortTeamRows, STATUS_FILTER_OPTIONS, teamErrorMessage,
  type ProjectFilter, type RoleFilter, type StatusFilter, type TeamFilters, type TeamRow,
} from "../utils/teamMembers";

const ROLE_FILTER_OPTIONS = TENANT_ROLES.map((value) => ({ value: value as Exclude<RoleFilter, "">, label: ROLE_LABELS[value] }));

export function OrganizationUsersPage() {
  const { user: me } = useAuth();
  const toast = useToast();
  const users = useResource("org-users", (signal) => listOrganizationUsers(signal), { keepPreviousOnReload: true });
  const invitations = useResource("org-invitations", (signal) => listInvitations(signal), { keepPreviousOnReload: true });
  const [filters, setFilters] = useState<TeamFilters>(DEFAULT_TEAM_FILTERS);
  const [change, setChange] = useState<MemberChange | null>(null);
  const [busy, setBusy] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [detailsKey, setDetailsKey] = useState<string | null>(null);
  /** Development links (no e-mail delivery) by invitation id, kept only in memory. */
  const [devLinks, setDevLinks] = useState<Record<string, string>>({});

  const state = combineStates(users.state, invitations.state);
  const allRows = useMemo(
    () => (users.data && invitations.data ? buildTeamRows(users.data, invitations.data, me?.id) : []),
    [users.data, invitations.data, me?.id],
  );
  const visible = useMemo(() => sortTeamRows(filterTeamRows(allRows, filters)), [allRows, filters]);
  const detailsRow = allRows.find((r) => r.key === detailsKey) ?? null;
  const reloadAll = () => { users.reload(); invitations.reload(); };
  const setFilter = <K extends keyof TeamFilters>(key: K, value: TeamFilters[K]) => setFilters((f) => ({ ...f, [key]: value }));

  const rememberLink = (invitation: Invitation, url: string | null) =>
    setDevLinks((links) => {
      const next = { ...links };
      if (url) next[invitation.id] = url;
      else delete next[invitation.id];
      return next;
    });

  const inviteActions = useInvitationActions<Invitation>({
    scope: "organization", resend: resendInvitation, revoke: revokeInvitation,
    onUpdated: (updated) => {
      invitations.setData((rows) => mergeInvitation(rows, updated));
      if (updated.status === "revoked") rememberLink(updated, null);
    },
    onResent: (created) => rememberLink(created.invitation, created.dev_invite_url),
    onRefresh: invitations.reload,
  });

  const applyChange = async (body: UserAdminUpdate) => {
    if (!change) return;
    setBusy(true);
    try {
      const updated = await updateOrganizationUser(change.row.id, body);
      users.setData((rows) => rows.map((r) => (r.id === updated.id ? { ...r, ...updated } : r)));
      const who = updated.full_name || updated.email;
      if (body.role) toast.success(`Role changed to ${roleLabel(updated.role)}`, who);
      else toast.success(updated.is_active ? "Employee activated" : "Employee deactivated", who);
      setChange(null);
      users.reload(); // project counts and sign-in state come from the server
    } catch (err) {
      toast.error("Not changed", teamErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const onAccountAction = (row: TeamRow, action: AccountAction) => {
    if (action === "details") setDetailsKey(row.key);
    else if (action === "role") setChange({ kind: "role", row });
    else setChange({ kind: "active", row, active: action === "activate" });
  };

  const onInvitationAction = async (row: TeamRow, action: RowInvitationAction) => {
    if (!row.invitation) return;
    if (action === "copy") {
      const url = devLinks[row.id];
      if (!url) return;
      try {
        await navigator.clipboard.writeText(url);
        toast.success("Development link copied", "No e-mail was sent; send the link over a trusted channel.");
      } catch {
        toast.error("Link not copied", "Copy it from the development link box instead.");
      }
      return;
    }
    inviteActions.request(row.invitation, action);
  };

  const others = !onlySelf(allRows);

  return (
    <div className="space-y-4">
      <PageHeader title="Team Members" description="Manage employees, invitations, roles and project access for your organisation."
                  action={<Button variant="primary" size="sm" onClick={() => setInviteOpen(true)}
                                  icon={<UserPlus className="h-3.5 w-3.5" aria-hidden="true" />}>Invite Employee</Button>} />

      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-4">
          <FormField label="Search" className="min-w-[12rem] flex-1">
            {(field) => (
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-dim" aria-hidden="true" />
                <Input {...field} type="search" placeholder="Name or e-mail" value={filters.search} className="pl-8"
                       onChange={(e) => setFilter("search", e.target.value)} />
              </div>
            )}
          </FormField>
          <FilterSelect<Exclude<RoleFilter, "">> label="Role" placeholder="All roles" value={filters.role} options={ROLE_FILTER_OPTIONS}
                                                 onChange={(v) => setFilter("role", v)} />
          <FilterSelect<StatusFilter> label="Status" value={filters.status} options={STATUS_FILTER_OPTIONS}
                                      onChange={(v) => setFilter("status", v || "current")} />
          <FilterSelect<Exclude<ProjectFilter, "">> label="Project access" placeholder="All" value={filters.project}
                                                    options={PROJECT_FILTER_OPTIONS} onChange={(v) => setFilter("project", v)} />
          {filtersActive(filters) && (
            <Button size="sm" variant="ghost" onClick={() => setFilters(DEFAULT_TEAM_FILTERS)}>Clear filters</Button>
          )}
        </div>

        <InvitationDevLink link={inviteActions.devLink} onDismiss={inviteActions.dismissDevLink} />

        {state.kind === "loading" && <SkeletonRows rows={5} label="Loading team members" className="px-5 pb-4" />}
        {state.kind === "error" && (
          <ErrorState title="Team members could not be loaded" message={state.message} onRetry={reloadAll} />
        )}
        {state.kind === "ready" && (() => {
          const message = emptyMessage(allRows, visible, filters);
          if (message) return <EmptyState title={message} action={message === NO_EMPLOYEES ? <InviteButton onClick={() => setInviteOpen(true)} /> : undefined} />;
          return (
            <>
              <p className="px-5 pb-2 text-[11px] text-text-dim" aria-live="polite">
                Showing {visible.length} of {allRows.length}. Role changes and deactivation take effect at the person's next request.
              </p>
              <TeamMembersTable rows={visible} currentRole={me?.role} busy={busy || inviteActions.busy} devLinks={devLinks}
                                onAccountAction={onAccountAction} onInvitationAction={onInvitationAction} />
              {!others && !filtersActive(filters) && (
                <EmptyState compact title={ONLY_YOU} action={<InviteButton onClick={() => setInviteOpen(true)} />} />
              )}
            </>
          );
        })()}
      </Card>

      <MemberChangeDialog change={change} busy={busy} onCancel={() => setChange(null)} onConfirm={applyChange} />
      <InvitationActionDialog actions={inviteActions} />

      <MemberDetailsDrawer row={detailsRow} onClose={() => setDetailsKey(null)}
                           invitations={detailsRow ? invitationsFor(invitations.data ?? [], detailsRow.email) : []} />

      <InviteEmployeeDrawer open={inviteOpen} onClose={() => setInviteOpen(false)}
                            onCreated={(created) => {
                              invitations.setData((rows) => [created.invitation, ...rows.filter((r) => r.id !== created.invitation.id)]);
                              rememberLink(created.invitation, created.dev_invite_url);
                              invitations.reload(); // a new invitation may close an expired one for the same address
                            }} />
    </div>
  );
}

function InviteButton({ onClick }: { onClick: () => void }) {
  return (
    <Button size="sm" variant="secondary" onClick={onClick} icon={<UserPlus className="h-3.5 w-3.5" aria-hidden="true" />}>
      Invite Employee
    </Button>
  );
}
