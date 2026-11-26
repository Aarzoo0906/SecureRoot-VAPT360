/**
 * Organisations (Super Admin): every tenant with its aggregate counts
 * (GET /platform/organizations). Create, edit name/contact, suspend or
 * reactivate (typed confirmation), list its users, and invite its
 * Organisation Admin. Counts only: no tenant findings or assets are shown.
 *
 * User management (2026-11-25): the per-organisation users drawer and the
 * "All organisation users" section both read GET /platform/users, open a
 * detail drawer (GET /platform/users/{id}) and activate/deactivate
 * Organisation Admins (PATCH, after a confirmation). Analysts and Viewers are
 * read-only here; the last active admin of an active organisation cannot be
 * deactivated.
 *
 * Invitation management (2026-11-25): the "Organisation Admin invitations"
 * section reads GET /platform/invitations (filters: organisation, status) and
 * resends (a new link; the previous one stops working) or revokes an open or
 * expired invitation after a confirmation. It refreshes after every action and
 * after the invite-admin drawer creates an invitation.
 *
 * Console (2026-11-26): search (name/identifier/contact) and status filter;
 * "Create Organisation" is a two-step drawer (details, then the first
 * Organisation Admin invitation or "Skip for now"); a row opens the detail
 * drawer (`#/platform-organizations/<id>`) with status, counts, users,
 * pending invitations and the platform audit events naming the organisation
 * (components/platform/OrganizationDrawers.tsx). Audit events are fetched
 * only when a detail drawer opens.
 */
import { Building, MailPlus, Pencil, Plus, Search, UserPlus, Users, X } from "lucide-react";
import { useEffect, useState, type FormEvent, type KeyboardEvent, type MouseEvent } from "react";
import { PageHeader, Pill } from "../components/admin/AdminUi";
import { InvitationActionDialog, InvitationDevLink, InvitationsTable } from "../components/admin/InvitationsTable";
import { PlatformUserDetailDrawer, PlatformUserFiltersBar, PlatformUsersTable, type StatusRequest } from "../components/admin/PlatformUsers";
import { CreateOrganizationDrawer, InviteAdminDrawer, OrganizationDetailDrawer } from "../components/platform/OrganizationDrawers";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FilterSelect, FormField, Input } from "../components/ui/FormField";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useInvitationActions } from "../hooks/useInvitationActions";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError, type FieldErrors } from "../services/api";
import {
  getPlatformUser, listPlatformInvitations, listPlatformOrganizations, listPlatformUsers,
  resendPlatformInvitation, revokePlatformInvitation, setPlatformUserStatus, updatePlatformOrganization,
  type PlatformInvitation, type PlatformOrganization, type PlatformUser,
} from "../services/platform";
import { formatDateTime } from "../utils/findings";
import {
  buildPlatformInvitationQuery, EMPTY_INVITATION_FILTERS, mergeInvitation, platformInvitationsKey, sortInvitations, STATUS_FILTER_OPTIONS,
  type InvitationFilters,
} from "../utils/invitations";
import { adminErrorMessage, emailError } from "../utils/organization";
import {
  EMPTY_ORGANIZATION_FILTERS, filterOrganizations, hasOrganizationFilters, ORGANIZATION_STATUS_OPTIONS, organizationCountSummary,
  organizationStatusLabel, statusChangeCopy, type OrganizationFilters,
} from "../utils/platformOrganizations";
import {
  buildPlatformUserQuery, EMPTY_FILTERS, hasActiveFilters, mergeUser, platformUserErrorMessage, platformUsersKey, sortPlatformUsers,
  statusActionFor, statusConfirmation, statusSuccessMessage, type PlatformUserFilters, type StatusAction,
} from "../utils/platformUsers";

/** Row action buttons must not also open the row's detail drawer. */
const stop = (event: MouseEvent | KeyboardEvent) => event.stopPropagation();

interface Props {
  /** Organisation whose detail drawer is open (from `#/platform-organizations/<id>`). */
  selectedId?: string | null;
  onSelect?: (id: string | null) => void;
}

export function PlatformOrganizationsPage({ selectedId: routeId = null, onSelect }: Props) {
  const toast = useToast();
  const orgs = useResource("platform-orgs", (signal) => listPlatformOrganizations(signal));
  const [filters, setFilters] = useState<OrganizationFilters>(EMPTY_ORGANIZATION_FILTERS);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<PlatformOrganization | null>(null);
  const [statusTarget, setStatusTarget] = useState<PlatformOrganization | null>(null);
  const [usersOf, setUsersOf] = useState<PlatformOrganization | null>(null);
  const [inviteTo, setInviteTo] = useState<PlatformOrganization | null>(null);
  const [localId, setLocalId] = useState<string | null>(null);
  const [invitationsVersion, setInvitationsVersion] = useState(0);
  const [busy, setBusy] = useState(false);
  const users = usePlatformUserManagement(usersOf);
  const invitations = usePlatformInvitations();

  // The route owns the selection when the shell passes onSelect; otherwise local state does.
  const selectedId = onSelect ? routeId : localId;
  const select = (id: string | null) => (onSelect ? onSelect(id) : setLocalId(id));
  const detail = selectedId ? orgs.data?.find((o) => o.id === selectedId) ?? null : null;

  const merge = (id: string, patch: Partial<PlatformOrganization>) =>
    orgs.setData((rows) => rows.map((r) => (r.id === id ? { ...r, ...patch } : r)));

  const invitationCreated = () => { invitations.list.reload(); setInvitationsVersion((v) => v + 1); };

  const copy = statusTarget ? statusChangeCopy(statusTarget) : null;
  const toggleStatus = async () => {
    if (!statusTarget || !copy) return;
    setBusy(true);
    try {
      const updated = await updatePlatformOrganization(statusTarget.id, { status: copy.next });
      merge(updated.id, updated);
      toast.success(copy.success, updated.name);
      setStatusTarget(null);
    } catch (err) {
      toast.error("Status not changed", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const all = orgs.data ?? [];
  const filtered = hasOrganizationFilters(filters);
  return (
    <div className="space-y-4">
      <PageHeader title="Organisations" description="Tenants on the platform with aggregate counts. Their data stays private to them. Select an organisation for its details."
                  action={<Button variant="primary" onClick={() => setCreating(true)} icon={<Plus className="h-4 w-4" aria-hidden="true" />}>Create Organisation</Button>} />
      <Card>
        <div className="flex flex-wrap items-end gap-3 border-b border-border px-5 py-3" role="search">
          <FormField label="Search" hint="Name, identifier or contact e-mail" className="w-full sm:w-72">
            {(field) => (
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-dim" aria-hidden="true" />
                <Input {...field} type="search" value={filters.search} maxLength={100} className="pl-8" placeholder="Search by name or identifier"
                       onChange={(e) => setFilters({ ...filters, search: e.target.value })} />
              </div>
            )}
          </FormField>
          <FilterSelect label="Status" value={filters.status} options={ORGANIZATION_STATUS_OPTIONS} placeholder="All"
                        onChange={(v) => setFilters({ ...filters, status: v })} />
          {filtered && (
            <Button size="sm" variant="ghost" onClick={() => setFilters(EMPTY_ORGANIZATION_FILTERS)} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Clear</Button>
          )}
          {orgs.data && (
            <p className="pb-2 text-xs text-text-muted" aria-live="polite">
              {organizationCountSummary(filterOrganizations(all, filters).length, all.length, filtered)}
            </p>
          )}
        </div>
        <ResourceState state={orgs.state} onRetry={orgs.reload} isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState icon={<Building className="h-6 w-6" aria-hidden="true" />}
                                          action={<Button size="sm" variant="primary" onClick={() => setCreating(true)}>Create Organisation</Button>}>
                         No organisations yet. Create the first one.
                       </EmptyState>}>
          {(rows) => {
            const shown = filterOrganizations(rows, filters);
            if (shown.length === 0) {
              return <EmptyState title="No organisations match" action={<Button size="sm" variant="ghost" onClick={() => setFilters(EMPTY_ORGANIZATION_FILTERS)}>Clear filters</Button>} />;
            }
            return (
              <Table rows={shown} rowKey={(r) => r.id} caption="Organisations" onRowClick={(r) => select(r.id)} selectedKey={selectedId} columns={[
                { key: "name", header: "Organisation", render: (r) => (
                  <span className="block min-w-0">
                    <span className="block truncate font-medium text-text-main">{r.name}</span>
                    <span className="block truncate font-mono text-[11px] text-text-dim">{r.slug}{r.contact_email ? ` · ${r.contact_email}` : ""}</span>
                  </span>
                ) },
                { key: "status", header: "Status", render: (r) => <Pill tone={r.status === "active" ? "success" : "warning"}>{organizationStatusLabel(r.status)}</Pill> },
                { key: "users", header: "Users", align: "right", render: (r) => <span title={`${r.stats.active_users} active`}>{r.stats.users}</span> },
                { key: "active", header: "Active users", align: "right", hideBelow: "lg", render: (r) => r.stats.active_users },
                { key: "projects", header: "Projects", align: "right", hideBelow: "md", render: (r) => r.stats.projects },
                { key: "created", header: "Created", hideBelow: "xl", render: (r) => formatDateTime(r.created_at) },
                { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => (
                  <div className="flex flex-wrap justify-end gap-1" onClick={stop} onKeyDown={stop}>
                    <Button size="sm" variant="ghost" onClick={() => setUsersOf(r)} aria-label={`Users of ${r.name}`} icon={<Users className="h-3.5 w-3.5" aria-hidden="true" />}>Users</Button>
                    <Button size="sm" variant="ghost" onClick={() => setInviteTo(r)} aria-label={`Invite admin to ${r.name}`} icon={<UserPlus className="h-3.5 w-3.5" aria-hidden="true" />}>Invite admin</Button>
                    <Button size="sm" variant="ghost" onClick={() => setEditing(r)} aria-label={`Edit ${r.name}`} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>
                    <Button size="sm" variant="ghost" onClick={() => setStatusTarget(r)} aria-label={`${r.status === "active" ? "Suspend" : "Activate"} ${r.name}`}>
                      {r.status === "active" ? "Suspend" : "Activate"}
                    </Button>
                  </div>
                ) },
              ]} />
            );
          }}
        </ResourceState>
      </Card>

      <AllUsersSection organizations={all} users={users} />

      <InvitationsSection organizations={all} invitations={invitations} />

      <OrganizationDetailDrawer org={detail} invitationsVersion={invitationsVersion} onClose={() => select(null)}
                                onEdit={setEditing} onStatus={setStatusTarget} onInvite={setInviteTo} onInvitationsChanged={invitations.list.reload} />
      <ConfirmDialog open={statusTarget !== null} busy={busy} onCancel={() => setStatusTarget(null)} onConfirm={toggleStatus}
                     tone={copy?.tone ?? "default"} requireText={copy?.next === "suspended" ? statusTarget?.slug : undefined}
                     title={copy?.title ?? ""} confirmLabel={copy?.confirmLabel ?? "Confirm"}>
        {copy?.body}
      </ConfirmDialog>
      <CreateOrganizationDrawer open={creating} existing={all} onClose={() => setCreating(false)}
                                onCreated={() => orgs.reload()} onInvited={invitationCreated}
                                onOpenOrganization={(id) => select(id)} />
      <EditOrganizationDrawer org={editing} onClose={() => setEditing(null)} onSaved={(id, patch) => { merge(id, patch); setEditing(null); }} />
      <OrganizationUsersDrawer org={usersOf} onClose={() => setUsersOf(null)} users={users} />
      <PlatformUserDetailDrawer open={users.detailId !== null} state={users.detail.state} onRetry={users.detail.reload}
                                onClose={() => users.setDetailId(null)} currentRole={users.currentRole} busy={users.busy} onStatus={users.requestStatus} />
      <ConfirmDialog open={users.pending !== null} busy={users.busy} onCancel={users.cancelStatus} onConfirm={users.applyStatus}
                     tone={users.confirmation?.tone ?? "default"} title={users.confirmation?.title ?? ""}
                     confirmLabel={users.confirmation?.confirmLabel ?? "Confirm"}>
        {users.confirmation?.body}
      </ConfirmDialog>
      <InvitationActionDialog actions={invitations.actions} />
      <InviteAdminDrawer org={inviteTo} onClose={() => setInviteTo(null)} onCreated={invitationCreated} />
    </div>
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

const SEARCH_DEBOUNCE_MS = 300;

/**
 * State shared by the users drawer, the "All organisation users" section and
 * the detail drawer: the lists, the selected user, and one confirmed status
 * change whose result is merged into every view and then refreshed (so the
 * last-active-admin flags of the other rows stay correct).
 */
function usePlatformUserManagement(drawerOrg: PlatformOrganization | null) {
  const { user: me } = useAuth();
  const currentRole = me?.role ?? null;
  const toast = useToast();

  const [filters, setFilters] = useState<PlatformUserFilters>(EMPTY_FILTERS);
  const [search, setSearch] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => setSearch(filters.search), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [filters.search]);
  const query = buildPlatformUserQuery({ ...filters, search });
  const all = useResource(platformUsersKey(query), (signal) => listPlatformUsers(query, signal), { keepPreviousOnReload: true });

  const orgQuery = buildPlatformUserQuery({ organizationId: drawerOrg?.id ?? "" });
  const orgUsers = useResource(`platform-org-users:${drawerOrg?.id ?? ""}`, (signal) => listPlatformUsers(orgQuery, signal),
                               { enabled: Boolean(drawerOrg), keepPreviousOnReload: true });

  const [detailId, setDetailId] = useState<string | null>(null);
  const detail = useResource(`platform-user:${detailId ?? ""}`, (signal) => getPlatformUser(detailId ?? "", signal), { enabled: detailId !== null });

  const [pending, setPending] = useState<{ user: PlatformUser; action: StatusAction } | null>(null);
  const [busy, setBusy] = useState(false);

  const requestStatus: StatusRequest = (user, action) => {
    // The UI only offers allowed actions; this keeps any other caller honest too.
    if (statusActionFor(user, currentRole) !== action) return;
    setPending({ user, action });
  };

  const refreshLists = () => { all.reload(); if (drawerOrg) orgUsers.reload(); };

  const applyStatus = async () => {
    if (!pending) return;
    setBusy(true);
    try {
      const updated = await setPlatformUserStatus(pending.user.id, pending.action === "activate");
      all.setData((rows) => mergeUser(rows, updated));
      orgUsers.setData((rows) => mergeUser(rows, updated));
      detail.setData((d) => (d.id === updated.id ? { ...d, ...updated } : d));
      toast.success(statusSuccessMessage(updated), updated.email);
    } catch (err) {
      toast.error("Status not changed", platformUserErrorMessage(err));
      if (detailId) detail.reload();
    } finally {
      refreshLists();
      setBusy(false);
      setPending(null);
    }
  };

  return {
    currentRole, filters, setFilters, all, orgUsers, detailId, setDetailId, detail, busy, pending,
    confirmation: pending ? statusConfirmation(pending.user, pending.action) : null,
    requestStatus, applyStatus, cancelStatus: () => setPending(null),
    openDetails: (user: PlatformUser) => setDetailId(user.id),
  };
}

type UserManagement = ReturnType<typeof usePlatformUserManagement>;

function AllUsersSection({ organizations, users }: { organizations: readonly PlatformOrganization[]; users: UserManagement }) {
  const { all, filters, setFilters } = users;
  const filtered = hasActiveFilters(filters);
  const count = all.state.kind === "ready" ? all.state.data.length : null;
  return (
    <Card>
      <CardHeader title="All organisation users"
                  description="Accounts across every organisation. Organisation Admins can be activated or deactivated here; Analysts and Viewers are managed by their Organisation Admin." />
      <PlatformUserFiltersBar filters={filters} organizations={organizations} onChange={setFilters}
                              summary={count === null ? null : `${count} user${count === 1 ? "" : "s"}${filtered ? " match" : ""}`} />
      <ResourceState state={all.state} onRetry={all.reload} isEmpty={(rows) => rows.length === 0}
                     empty={filtered
                       ? <EmptyState title="No users match these filters" action={<Button size="sm" variant="ghost" onClick={() => setFilters(EMPTY_FILTERS)}>Clear filters</Button>} />
                       : <EmptyState icon={<Users className="h-6 w-6" aria-hidden="true" />}>No organisation users yet. Invite an Organisation Admin from the table above.</EmptyState>}>
        {(rows) => (
          <PlatformUsersTable rows={sortPlatformUsers(rows)} caption="All organisation users" showOrganization
                              currentRole={users.currentRole} busy={users.busy} onDetails={users.openDetails} onStatus={users.requestStatus} />
        )}
      </ResourceState>
    </Card>
  );
}

/** GET /platform/invitations with filters, plus the shared resend/revoke flow. */
function usePlatformInvitations() {
  const [filters, setFilters] = useState<InvitationFilters>(EMPTY_INVITATION_FILTERS);
  const query = buildPlatformInvitationQuery(filters);
  const list = useResource(platformInvitationsKey(query), (signal) => listPlatformInvitations(query, signal), { keepPreviousOnReload: true });
  const actions = useInvitationActions<PlatformInvitation>({
    scope: "platform", resend: resendPlatformInvitation, revoke: revokePlatformInvitation,
    onUpdated: (updated) => list.setData((rows) => mergeInvitation(rows, updated)),
    onRefresh: list.reload,
  });
  return { filters, setFilters, list, actions };
}

type InvitationManagement = ReturnType<typeof usePlatformInvitations>;

function InvitationsSection({ organizations, invitations }: { organizations: readonly PlatformOrganization[]; invitations: InvitationManagement }) {
  const { filters, setFilters, list, actions } = invitations;
  const filtered = Boolean(filters.organizationId || filters.status);
  const orgOptions = [...organizations].sort((a, b) => a.name.localeCompare(b.name)).map((o) => ({ value: o.id, label: o.name }));
  const count = list.state.kind === "ready" ? list.state.data.length : null;
  return (
    <Card>
      <CardHeader title="Organisation Admin invitations"
                  description="Invitations sent to Organisation Admins across organisations, newest first. Resend issues a new link (the previous one stops working); revoke stops an unused link." />
      <div className="flex flex-wrap items-end gap-3 px-5 py-3">
        <FilterSelect label="Organisation" value={filters.organizationId} options={orgOptions} placeholder="All organisations"
                      onChange={(v) => setFilters({ ...filters, organizationId: v })} />
        <FilterSelect label="Invitation status" value={filters.status} options={STATUS_FILTER_OPTIONS} placeholder="Any status"
                      onChange={(v) => setFilters({ ...filters, status: v })} />
        {count !== null && <p className="pb-2 text-xs text-text-muted" aria-live="polite">{`${count} invitation${count === 1 ? "" : "s"}${filtered ? " match" : ""}`}</p>}
      </div>
      <InvitationDevLink link={actions.devLink} onDismiss={actions.dismissDevLink} />
      <ResourceState state={list.state} onRetry={list.reload} isEmpty={(rows) => rows.length === 0}
                     empty={filtered
                       ? <EmptyState title="No invitations match these filters" action={<Button size="sm" variant="ghost" onClick={() => setFilters(EMPTY_INVITATION_FILTERS)}>Clear filters</Button>} />
                       : <EmptyState icon={<MailPlus className="h-6 w-6" aria-hidden="true" />}>No Organisation Admin invitations yet. Use "Invite admin" on an organisation above.</EmptyState>}>
        {(rows) => (
          <InvitationsTable rows={sortInvitations(rows)} caption="Organisation Admin invitations" scope="platform" showOrganization
                            currentRole={actions.currentRole} busy={actions.busy} onAction={actions.request} />
        )}
      </ResourceState>
    </Card>
  );
}

function OrganizationUsersDrawer({ org, onClose, users }: { org: PlatformOrganization | null; onClose: () => void; users: UserManagement }) {
  const { orgUsers } = users;
  return (
    <Drawer open={org !== null} onClose={onClose} size="lg" title={`Users of ${org?.name ?? ""}`} description="Accounts only; no tenant data.">
      {org && (
        <ResourceState state={orgUsers.state} onRetry={orgUsers.reload} compact isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState compact>No users yet. Invite the Organisation Admin.</EmptyState>}>
          {(rows) => (
            <PlatformUsersTable rows={sortPlatformUsers(rows)} caption={`Users of ${org.name}`} dense
                                currentRole={users.currentRole} busy={users.busy} onDetails={users.openDetails} onStatus={users.requestStatus} />
          )}
        </ResourceState>
      )}
    </Drawer>
  );
}
