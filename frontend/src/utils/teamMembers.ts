/**
 * Team Members (Organisation Admin, 2026-11-26): one list of employees and
 * invitations, its statuses, filters, search, sorting and wording, plus the
 * invitation form rules. Pure, so it runs under `node --test`
 * (teamMembers.test.ts); the backend enforces every rule again.
 *
 * Sources: GET /organization/users and GET /organization/invitations.
 *  - An account row per user: Active, or Deactivated when `is_active` is false.
 *  - An invitation row per open (Pending) or expired-but-never-closed
 *    (Expired) invitation. Accepted invitations are the account row; revoked
 *    and superseded ones are not shown. An invitation for an e-mail that
 *    already has an account is never shown as a separate person.
 */
import { ApiError } from "../services/api.ts";
import type { UserRole } from "../services/auth.ts";
import type { Invitation, OrgUser, ProjectAccessGrant, ProjectAccessRole } from "../services/organization.ts";
import type { LoadState } from "./loadState.ts";
import { invitationActions } from "./invitations.ts";
import { adminErrorMessage, emailError } from "./organization.ts";

// ---------------------------------------------------------------- rows

export type TeamStatus = "active" | "pending" | "expired" | "deactivated";

export interface TeamRow {
  /** Unique across both kinds ("user:<id>" / "invitation:<id>"). */
  key: string;
  kind: "account" | "invitation";
  id: string;
  /** Null when an invitation carries no name. */
  name: string | null;
  email: string;
  role: string;
  status: TeamStatus;
  /** Explicit project count; null means every project (Organisation Admin) or unknown. */
  projectCount: number | null;
  invitedByName: string | null;
  invitedByEmail: string | null;
  /** Accounts: when they joined; invitations: when the invitation was sent. */
  date: string | null;
  lastLoginAt: string | null;
  isSelf: boolean;
  user?: OrgUser;
  invitation?: Invitation;
}

const lower = (s: string) => s.trim().toLowerCase();

export function accountRow(user: OrgUser, meId: string | null | undefined): TeamRow {
  return {
    key: `user:${user.id}`, kind: "account", id: user.id,
    name: user.full_name || null, email: user.email, role: user.role,
    status: user.is_active ? "active" : "deactivated",
    projectCount: user.role === "admin" ? null : (user.project_count ?? null),
    invitedByName: user.invited_by_name ?? null, invitedByEmail: user.invited_by_email ?? null,
    date: user.created_at, lastLoginAt: user.last_login_at ?? null,
    isSelf: Boolean(meId) && user.id === meId, user,
  };
}

/** Pending, Expired, or null when the invitation is not shown (accepted, revoked, superseded). */
export function invitationTeamStatus(inv: Pick<Invitation, "status" | "accepted_at" | "revoked_at">): "pending" | "expired" | null {
  if (inv.accepted_at || inv.revoked_at) return null;
  if (inv.status === "open") return "pending";
  if (inv.status === "expired") return "expired";
  return null;
}

export function invitationRow(inv: Invitation): TeamRow | null {
  const status = invitationTeamStatus(inv);
  if (!status) return null;
  return {
    key: `invitation:${inv.id}`, kind: "invitation", id: inv.id,
    name: inv.full_name?.trim() || null, email: inv.email, role: inv.role, status,
    projectCount: inv.role === "admin" ? null : (inv.project_access?.length ?? 0),
    invitedByName: inv.invited_by_name ?? null, invitedByEmail: inv.invited_by_email ?? null,
    date: inv.created_at, lastLoginAt: null, isSelf: false, invitation: inv,
  };
}

/**
 * Merge accounts and invitations into one list (unsorted, unfiltered). At
 * most one invitation row per e-mail (the newest), and none for an e-mail
 * that already has an account.
 */
export function buildTeamRows(users: readonly OrgUser[], invitations: readonly Invitation[], meId?: string | null): TeamRow[] {
  const rows = users.map((u) => accountRow(u, meId));
  const accounts = new Set(users.map((u) => lower(u.email)));
  const newest = new Map<string, Invitation>();
  for (const inv of invitations) {
    if (!invitationTeamStatus(inv)) continue;
    const email = lower(inv.email);
    if (accounts.has(email)) continue;
    const seen = newest.get(email);
    if (!seen || inv.created_at > seen.created_at) newest.set(email, inv);
  }
  for (const inv of newest.values()) {
    const row = invitationRow(inv);
    if (row) rows.push(row);
  }
  return rows;
}

// ---------------------------------------------------------------- labels

export const TEAM_STATUS_LABELS: Readonly<Record<TeamStatus, string>> = {
  active: "Active", pending: "Pending", expired: "Expired", deactivated: "Deactivated",
};

/** Subset of the Pill tones in components/admin/AdminUi.tsx. */
export type TeamTone = "success" | "primary" | "warning" | "info";
export const TEAM_STATUS_TONES: Readonly<Record<TeamStatus, TeamTone>> = {
  active: "success", pending: "primary", expired: "warning", deactivated: "info",
};

export const displayName = (row: Pick<TeamRow, "name" | "email">): string => row.name || row.email;

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** "All projects" for Organisation Admins, "N projects" / "No projects" for others. */
export function projectAccessText(row: Pick<TeamRow, "role" | "projectCount">): string {
  if (row.role === "admin") return "All projects";
  if (row.projectCount === null) return "—";
  if (row.projectCount === 0) return "No projects";
  return plural(row.projectCount, "project", "projects");
}

export function invitedByText(row: Pick<TeamRow, "invitedByName" | "invitedByEmail">): string {
  return row.invitedByName || row.invitedByEmail || "—";
}

export const lastSignInText = (lastLoginAt: string | null, format: (iso: string) => string): string =>
  lastLoginAt ? format(lastLoginAt) : "Never";

/** Label for the date column value: joined (accounts) or invited (invitations). */
export const dateKindLabel = (row: Pick<TeamRow, "kind">): "Joined" | "Invited" => (row.kind === "account" ? "Joined" : "Invited");

// ---------------------------------------------------------------- filters

export type StatusFilter = "current" | TeamStatus | "all";
export type ProjectFilter = "" | "has" | "none" | "all-projects";
export type RoleFilter = "" | UserRole;

export interface TeamFilters {
  search: string;
  role: RoleFilter;
  status: StatusFilter;
  project: ProjectFilter;
}

export const DEFAULT_TEAM_FILTERS: TeamFilters = { search: "", role: "", status: "current", project: "" };

export const STATUS_FILTER_OPTIONS: ReadonlyArray<{ value: StatusFilter; label: string }> = [
  { value: "current", label: "Active, pending and expired" },
  { value: "active", label: "Active" },
  { value: "pending", label: "Pending" },
  { value: "expired", label: "Expired" },
  { value: "deactivated", label: "Deactivated" },
  { value: "all", label: "All" },
];

export const PROJECT_FILTER_OPTIONS: ReadonlyArray<{ value: Exclude<ProjectFilter, "">; label: string }> = [
  { value: "has", label: "Has project access" },
  { value: "none", label: "No project access" },
  { value: "all-projects", label: "All projects (admins)" },
];

export function matchesStatus(status: TeamStatus, filter: StatusFilter): boolean {
  if (filter === "all") return true;
  if (filter === "current") return status !== "deactivated";
  return status === filter;
}

export function matchesProject(row: Pick<TeamRow, "role" | "projectCount">, filter: ProjectFilter): boolean {
  if (!filter) return true;
  if (filter === "all-projects") return row.role === "admin";
  if (row.role === "admin") return false;
  const n = row.projectCount ?? 0;
  return filter === "has" ? n > 0 : n === 0;
}

export function matchesSearch(row: Pick<TeamRow, "name" | "email">, search: string): boolean {
  const q = lower(search);
  if (!q) return true;
  return (row.name ?? "").toLowerCase().includes(q) || row.email.toLowerCase().includes(q);
}

export function filterTeamRows<R extends TeamRow>(rows: readonly R[], filters: TeamFilters): R[] {
  return rows.filter((r) =>
    matchesStatus(r.status, filters.status)
    && (!filters.role || r.role === filters.role)
    && matchesProject(r, filters.project)
    && matchesSearch(r, filters.search));
}

export const filtersActive = (f: TeamFilters): boolean =>
  Boolean(f.search.trim() || f.role || f.project || f.status !== DEFAULT_TEAM_FILTERS.status);

const STATUS_ORDER: Readonly<Record<TeamStatus, number>> = { active: 0, pending: 1, expired: 2, deactivated: 3 };

/** Status (active, pending, expired, deactivated), then name or e-mail (case-insensitive), then e-mail. Does not mutate. */
export function sortTeamRows<R extends TeamRow>(rows: readonly R[]): R[] {
  return [...rows].sort((a, b) =>
    STATUS_ORDER[a.status] - STATUS_ORDER[b.status]
    || displayName(a).localeCompare(displayName(b), undefined, { sensitivity: "base" })
    || a.email.localeCompare(b.email)
    || a.key.localeCompare(b.key));
}

// ---------------------------------------------------------------- empty states

export const NO_EMPLOYEES = "No employees yet. Invite your first team member.";
/** Shown under the signed-in admin's own row, so it must not say the list is empty. */
export const ONLY_YOU = "You are the only team member so far. Invite your first team member.";
export const NO_PENDING = "No pending invitations.";
export const NO_MATCHES = "No team members match your filters.";
export const NO_ACTIVITY = "No recent activity.";

/** True when the organisation has nobody but the signed-in admin and no invitations. */
export const onlySelf = (rows: readonly Pick<TeamRow, "isSelf">[]): boolean => rows.every((r) => r.isSelf);

/** Message when the visible list is empty; null when there is something to show. */
export function emptyMessage(all: readonly TeamRow[], visible: readonly TeamRow[], filters: TeamFilters): string | null {
  if (visible.length > 0) return null;
  if (all.length === 0 || (onlySelf(all) && !filtersActive(filters))) return NO_EMPLOYEES;
  if (filters.status === "pending") return NO_PENDING;
  return NO_MATCHES;
}

// ---------------------------------------------------------------- actions

export const SELF_REASON = "You cannot change the role of, or deactivate, your own account.";

export interface AccountActions {
  details: boolean;
  changeRole: boolean;
  toggleActive: boolean;
  /** Shown on the disabled buttons (own account). */
  disabledReason?: string;
}

export function accountActions(row: Pick<TeamRow, "kind" | "isSelf" | "role">, currentRole: string | null | undefined): AccountActions {
  const none: AccountActions = { details: false, changeRole: false, toggleActive: false };
  if (currentRole !== "admin" || row.kind !== "account") return none;
  if (row.role === "super_admin") return { ...none, details: true };
  if (row.isSelf) return { details: true, changeRole: false, toggleActive: false, disabledReason: SELF_REASON };
  return { details: true, changeRole: true, toggleActive: true };
}

export interface TeamInvitationActions {
  resend: boolean;
  /** Pending invitations only. */
  revoke: boolean;
}

export function teamInvitationActions(row: Pick<TeamRow, "kind" | "invitation">, currentRole: string | null | undefined): TeamInvitationActions {
  if (row.kind !== "invitation" || !row.invitation) return { resend: false, revoke: false };
  const a = invitationActions(row.invitation, currentRole, "organization");
  return { resend: a.resend, revoke: a.revoke && row.invitation.status === "open" };
}

// ---------------------------------------------------------------- role change

export interface RoleChangeConfirmation {
  title: string;
  body: string;
  confirmLabel: string;
  /** Promotion to Organisation Admin: needs the extra acknowledgement and `confirm_admin: true`. */
  promotion: boolean;
}

export const ADMIN_ACK = "I understand this person will be able to manage the organisation and its employees";

export function roleChangeConfirmation(name: string, from: string, to: string, label: (r: string) => string): RoleChangeConfirmation {
  if (to === "admin") {
    return {
      title: "Make this person an Organisation Admin?",
      body: `${name} will be able to manage the organisation, its employees, invitations and settings, and will have access to every project.`,
      confirmLabel: "Make Organisation Admin", promotion: true,
    };
  }
  return {
    title: "Change role?",
    body: `${name} will become ${label(to)} (${label(from)} now). The change applies from their next request.`,
    confirmLabel: "Change role", promotion: false,
  };
}

/** PATCH body for a role change; `confirm_admin` only after the promotion was acknowledged. */
export function roleChangeBody(to: UserRole, acknowledged: boolean): { role: UserRole; confirm_admin?: boolean } {
  return to === "admin" && acknowledged ? { role: to, confirm_admin: true } : { role: to };
}

// ---------------------------------------------------------------- invitation form

export const INVITE_ROLE_HINTS: Readonly<Record<UserRole, string>> = {
  analyst: "Can perform permitted security assessment activities on assigned projects.",
  viewer: "Can view assigned project information and reports without making changes.",
  admin: "Can manage the organisation and its employees.",
};

export const ADMIN_PROJECTS_NOTE = "Organisation Admins can access every project.";
export const ACCESS_STARTS_NOTE = "Access starts when the employee accepts the invitation.";

export const PROJECT_ACCESS_LABELS: Readonly<Record<ProjectAccessRole, string>> = {
  analyst: "Can work on",
  viewer: "View only",
};

/** Access levels a project may be given for the invited role (none for admins). */
export function accessLevelsFor(role: UserRole): ProjectAccessRole[] {
  if (role === "admin") return [];
  if (role === "viewer") return ["viewer"];
  return ["analyst", "viewer"];
}

/** Default level when a project is ticked. */
export const defaultAccessFor = (role: UserRole): ProjectAccessRole => (role === "analyst" ? "analyst" : "viewer");

/**
 * Selected projects → request grants for the chosen role: none for an
 * Organisation Admin, and a Viewer never gets more than view-only access.
 */
export function projectGrants(selected: Readonly<Record<string, ProjectAccessRole>>, role: UserRole): ProjectAccessGrant[] {
  if (role === "admin") return [];
  return Object.entries(selected)
    .map(([project_id, level]) => ({ project_id, role: role === "viewer" ? "viewer" as const : level }))
    .sort((a, b) => a.project_id.localeCompare(b.project_id));
}

export interface InviteFormValues {
  name: string;
  email: string;
  role: UserRole;
  adminAcknowledged: boolean;
}

export interface InviteFormErrors {
  name?: string;
  email?: string;
  adminAcknowledged?: string;
}

export const ADMIN_ACK_REQUIRED = "Confirm that this person should become an Organisation Admin.";

export function validateInvite(values: InviteFormValues): InviteFormErrors {
  const errors: InviteFormErrors = {};
  const email = emailError(values.email);
  if (email) errors.email = email;
  if (values.name.trim().length > 150) errors.name = "Use at most 150 characters.";
  if (values.role === "admin" && !values.adminAcknowledged) errors.adminAcknowledged = ADMIN_ACK_REQUIRED;
  return errors;
}

export const hasErrors = (errors: InviteFormErrors): boolean => Object.values(errors).some(Boolean);

/** Outcome line after an invitation was created or resent. Never claims an e-mail when none was sent. */
export function deliveryText(created: { emailed: boolean; dev_invite_url: string | null; invitation: Pick<Invitation, "email"> }): string {
  if (created.emailed) return `An invitation e-mail was sent to ${created.invitation.email}.`;
  if (created.dev_invite_url) return "No e-mail was sent because e-mail delivery is not configured. Copy the development link below and send it over a trusted channel.";
  return "No e-mail was sent.";
}

// ---------------------------------------------------------------- errors

/** Wording for Team Members errors: the server's own detail for 409/422/404, otherwise generic. */
export function teamErrorMessage(error: unknown, fallback = "The change was not saved."): string {
  if (error instanceof ApiError) {
    if (error.status === 429) return "Too many requests; try again later.";
    if (error.status === 403) return "Only Organisation Admins can manage team members.";
    if ((error.status === 409 || error.status === 422 || error.status === 404) && error.detail) return error.detail;
  }
  return adminErrorMessage(error, fallback);
}

/** Invitation history for one e-mail (all statuses), newest first. */
export const invitationsFor = <I extends Pick<Invitation, "email" | "created_at">>(invitations: readonly I[], email: string): I[] =>
  invitations.filter((i) => lower(i.email) === lower(email)).sort((a, b) => b.created_at.localeCompare(a.created_at));

/** Both lists must load before the merged list can be shown; the first error wins. */
export function combineStates<A, B>(a: LoadState<A>, b: LoadState<B>): LoadState<[A, B]> {
  if (a.kind === "error") return a;
  if (b.kind === "error") return b;
  if (a.kind === "loading" || b.kind === "loading") return { kind: "loading" };
  return { kind: "ready", data: [a.data, b.data] };
}
