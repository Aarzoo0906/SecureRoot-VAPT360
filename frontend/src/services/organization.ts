/**
 * Own organisation (2026-11-23) — source of truth: app/api/routes/organization.py,
 * app/schemas/organization.py. Reads are open to members; writes need the
 * Organisation Admin role (the backend enforces it).
 */
import { request } from "./api.ts";
import type { UserRole } from "./auth.ts";
import { listClientProjects, listClients, MAX_CLIENT_PAGE, type ProjectStatus } from "./clients.ts";

export type OrganizationStatus = "active" | "suspended";

export interface Organization {
  id: string;
  name: string;
  slug: string;
  status: OrganizationStatus;
  contact_email: string | null;
  created_at: string;
  updated_at: string;
}

export interface OrganizationUpdate {
  name?: string;
  contact_email?: string | null;
}

export interface OrgUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole | "super_admin";
  is_active: boolean;
  organization_id: string | null;
  created_at: string;
  /**
   * Team Members fields (GET /organization/users, 2026-11-26). Optional in the
   * type because the platform routes that reuse OrgUser may omit them.
   */
  last_login_at?: string | null;
  invited_by_name?: string | null;
  invited_by_email?: string | null;
  invited_at?: string | null;
  /** Explicit project assignments; null for Organisation Admins (every project). */
  project_count?: number | null;
}

export interface UserAdminUpdate {
  role?: UserRole;
  is_active?: boolean;
  /** Required (true) by the backend when promoting someone to Organisation Admin. */
  confirm_admin?: boolean;
}

/** Project access level given with an invitation (never more than the invited role). */
export type ProjectAccessRole = "analyst" | "viewer";

export interface InvitationProjectAccess {
  project_id: string;
  project_name: string;
  role: ProjectAccessRole;
}

export interface ProjectAccessGrant {
  project_id: string;
  role: ProjectAccessRole;
}

export type InvitationStatus = "open" | "accepted" | "revoked" | "expired";

export interface Invitation {
  id: string;
  organization_id: string;
  email: string;
  role: UserRole;
  created_at: string;
  expires_at: string;
  accepted_at: string | null;
  revoked_at: string | null;
  status: InvitationStatus;
  /** Organisation route (2026-11-26); optional because platform rows may omit them. */
  full_name?: string | null;
  invited_by_name?: string | null;
  invited_by_email?: string | null;
  project_access?: InvitationProjectAccess[];
}

export interface InvitationCreate {
  email: string;
  role: UserRole;
  full_name?: string;
  project_access?: ProjectAccessGrant[];
  /** Must be true for role "admin" (422 otherwise). */
  confirm_admin?: boolean;
}

export interface InvitationCreated {
  invitation: Invitation;
  emailed: boolean;
  /** Development only (no SMTP configured): pass this link on manually. */
  dev_invite_url: string | null;
}

const BASE = "/api/v1/organization";

export const getOrganization = (signal?: AbortSignal) => request<Organization>(BASE, { signal });

export const updateOrganization = (body: OrganizationUpdate) =>
  request<Organization>(BASE, { method: "PATCH", body });

/** Up to 500 accounts (the backend maximum), oldest first. */
export const listOrganizationUsers = (signal?: AbortSignal) =>
  request<OrgUser[]>(`${BASE}/users`, { query: { limit: 500 }, signal });

/**
 * 409 when an admin would demote or deactivate themselves, or when the last
 * active Organisation Admin would go; 422 when promoting to admin without
 * `confirm_admin: true`.
 */
export const updateOrganizationUser = (userId: string, body: UserAdminUpdate) =>
  request<OrgUser>(`${BASE}/users/${encodeURIComponent(userId)}`, { method: "PATCH", body });

export const listInvitations = (signal?: AbortSignal) => request<Invitation[]>(`${BASE}/invitations`, { signal });

/**
 * 409 for a duplicate open invitation, an existing account, or SMTP missing
 * outside development; 422 for admin without `confirm_admin`, admin with
 * project access, or a viewer given analyst access; 404 for an unknown project.
 * Optional fields are sent only when set.
 */
export function createInvitation(input: InvitationCreate) {
  const body: InvitationCreate = { email: input.email, role: input.role };
  const name = input.full_name?.trim();
  if (name) body.full_name = name;
  if (input.project_access && input.project_access.length > 0) body.project_access = input.project_access;
  if (input.confirm_admin) body.confirm_admin = true;
  return request<InvitationCreated>(`${BASE}/invitations`, { method: "POST", body });
}

export const revokeInvitation = (invitationId: string) =>
  request<Invitation>(`${BASE}/invitations/${encodeURIComponent(invitationId)}/revoke`, { method: "POST" });

/**
 * Re-issue an open or expired invitation (2026-11-25): a NEW link with a fresh
 * expiry on the same invitation id; the previous link stops working. 409 for
 * accepted/revoked/superseded invitations, a suspended organisation, an
 * existing account, or failed/unconfigured delivery (then nothing changed and
 * the previous link still works). 429 when resent too often.
 */
export const resendInvitation = (invitationId: string) =>
  request<InvitationCreated>(`${BASE}/invitations/${encodeURIComponent(invitationId)}/resend`, { method: "POST" });

// ---------------------------------------------------------------- user → project overview (2026-11-25)

/** Project lifecycle as returned on an assignment (mirrors services/clients.ts ProjectStatus). */
export type AssignmentProjectStatus = "planning" | "active" | "on_hold" | "completed" | "archived";

/** One explicit project membership of a user. */
export interface UserProjectAssignment {
  project_id: string;
  /**
   * Organisation route: the project's name and code. Platform (Super Admin)
   * route: always null; names and codes are tenant data (migration d5f7a9c1e3b2).
   */
  project_name: string | null;
  project_code: string | null;
  project_status: AssignmentProjectStatus;
  organization_id: string;
  organization_name: string;
  /** The membership role. */
  project_role: "analyst" | "viewer";
  /** What the user can actually do there: never more than the account role. */
  effective_role: "admin" | "analyst" | "viewer";
  origin: "manual" | "backfill" | "invitation";
  assigned_at: string;
}

/**
 * A user's project access. Organisation Admins reach every project of their
 * organisation through their account role (`organization_wide_access`), not
 * through memberships.
 */
export interface UserProjectAccess {
  user_id: string;
  email: string;
  full_name: string;
  account_role: "admin" | "analyst" | "viewer";
  is_active: boolean;
  organization_id: string;
  organization_name: string;
  organization_wide_access: boolean;
  organization_project_count: number;
  assignments: UserProjectAssignment[];
}

/** Organisation Admin only, own organisation: 404 for other organisations or unknown users. */
export const getOrganizationUserProjects = (userId: string, signal?: AbortSignal) =>
  request<UserProjectAccess>(`${BASE}/users/${encodeURIComponent(userId)}/projects`, { signal });

// ---------------------------------------------------------------- Team Members (2026-11-26)

/** One audit event about a user (GET /organization/users/{id}/activity). */
export interface UserActivityEvent {
  occurred_at: string;
  event_type: string;
  detail: string;
  actor_name: string | null;
}

export const getOrganizationUserActivity = (userId: string, signal?: AbortSignal) =>
  request<UserActivityEvent[]>(`${BASE}/users/${encodeURIComponent(userId)}/activity`, { query: { limit: 30 }, signal });

/** A project as offered in the invitation project picker. */
export interface PickerProject {
  id: string;
  name: string;
  code: string | null;
  client_name: string;
  status: ProjectStatus;
}

/**
 * Every project of the organisation for the invitation picker. There is no
 * global project list endpoint, so this walks the clients (the Projects page
 * pattern); Organisation Admins see every client and project.
 */
export async function listOrganizationProjects(signal?: AbortSignal): Promise<PickerProject[]> {
  const clients = await listClients({ limit: MAX_CLIENT_PAGE }, signal);
  const pages = await Promise.all(clients.map(async (c) => {
    const projects = await listClientProjects(c.id, { limit: 200 }, signal);
    return projects.map((p) => ({ id: p.id, name: p.name, code: p.code, client_name: c.name, status: p.status }));
  }));
  return pages.flat();
}
