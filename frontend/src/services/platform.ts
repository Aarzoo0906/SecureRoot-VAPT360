/**
 * Platform operation (2026-11-23), Super Admin only — source of truth:
 * app/api/routes/platform.py. Aggregate counts and organisation lifecycle;
 * never an organisation's findings, assets or reports.
 */
import { request } from "./api.ts";
import type { AuditEvent } from "./auditEvents.ts";
import type {
  Invitation, InvitationCreated, InvitationStatus, Organization, OrganizationStatus, OrgUser, UserProjectAccess,
} from "./organization.ts";

export interface PlatformOverview {
  organizations: number;
  active_organizations: number;
  suspended_organizations: number;
  users: number;
  projects: number;
  scan_jobs: number;
  open_findings: number;
  worker_status: string;
  healthy_workers: number;
  // Platform administration metrics (2026-11-26). Real data only: counts,
  // organisation names and platform audit events; never tenant findings.
  active_users: number;
  pending_invitations: number;
  recent_organizations: PlatformRecentOrganization[];
  recent_activity: PlatformActivityItem[];
  /** Always 14 UTC days, oldest first. */
  daily_activity: PlatformActivityDay[];
  /** Top 8 organisations by user count. */
  users_by_organization: PlatformOrganizationUsers[];
}

export interface PlatformRecentOrganization {
  id: string;
  name: string;
  slug: string;
  status: OrganizationStatus;
  created_at: string;
  users: number;
}

export interface PlatformActivityItem {
  occurred_at: string;
  event_type: string;
  detail: string;
  actor_name: string | null;
}

export interface PlatformActivityDay {
  /** YYYY-MM-DD (UTC). */
  day: string;
  events: number;
  organizations_created: number;
}

export interface PlatformOrganizationUsers {
  name: string;
  users: number;
  active_users: number;
}

export interface OrganizationStats {
  users: number;
  active_users: number;
  clients: number;
  projects: number;
  scan_jobs: number;
  open_findings: number;
}

export interface PlatformOrganization extends Organization {
  stats: OrganizationStats;
}

export interface OrganizationCreate {
  name: string;
  slug: string;
  contact_email?: string;
}

export interface PlatformOrganizationUpdate {
  name?: string;
  contact_email?: string | null;
  status?: OrganizationStatus;
}

const BASE = "/api/v1/platform";
const org = (id: string) => `${BASE}/organizations/${encodeURIComponent(id)}`;

export const getPlatformOverview = (signal?: AbortSignal) => request<PlatformOverview>(`${BASE}/overview`, { signal });

export const listPlatformOrganizations = (signal?: AbortSignal) =>
  request<PlatformOrganization[]>(`${BASE}/organizations`, { signal });

export const createPlatformOrganization = (body: OrganizationCreate) =>
  request<Organization>(`${BASE}/organizations`, { method: "POST", body });

export const getPlatformOrganization = (id: string, signal?: AbortSignal) =>
  request<PlatformOrganization>(org(id), { signal });

export const updatePlatformOrganization = (id: string, body: PlatformOrganizationUpdate) =>
  request<Organization>(org(id), { method: "PATCH", body });

export const listPlatformOrganizationUsers = (id: string, signal?: AbortSignal) =>
  request<OrgUser[]>(`${org(id)}/users`, { signal });

/**
 * Bootstrap a tenant: only the Organisation Admin role may be invited here.
 * `fullName` is optional; an empty one is not sent. 409 when an account or an
 * open invitation already exists for the e-mail, or the organisation is suspended.
 */
export const inviteOrganizationAdmin = (id: string, email: string, fullName?: string) => {
  const name = fullName?.trim();
  return request<InvitationCreated>(`${org(id)}/invitations`, {
    method: "POST", body: { email, role: "admin", ...(name ? { full_name: name } : {}) },
  });
};

/** Platform-level audit events only (organisation-less rows), newest first; limit 1-500, offset >= 0, no total. */
export const MAX_PLATFORM_AUDIT_PAGE = 500;

export const listPlatformAuditEvents = (params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
  request<AuditEvent[]>(`${BASE}/audit-events`, { query: { ...params }, signal });

// ---------------------------------------------------------------- platform users (2026-11-25)

/** Tenant account roles listed by GET /platform/users (super admins are never listed). */
export type PlatformUserRole = "admin" | "analyst" | "viewer";

export interface PlatformUser {
  id: string;
  email: string;
  full_name: string;
  role: PlatformUserRole;
  is_active: boolean;
  organization_id: string;
  created_at: string;
  updated_at: string;
  organization_name: string;
  organization_slug: string;
  organization_status: OrganizationStatus;
  /** True only for Organisation Admins: the only accounts a Super Admin may (de)activate. */
  manageable: boolean;
  /** Deactivating would leave an active organisation without an active Organisation Admin (API answers 409). */
  last_active_admin: boolean;
}

export interface PlatformUserDetail extends PlatformUser {
  password_changed_at: string | null;
  invited_by_email: string | null;
  invitation_accepted_at: string | null;
}

/** Query for GET /platform/users; `is_active` is sent as "true"/"false". */
export interface PlatformUserQuery {
  organization_id?: string;
  role?: PlatformUserRole;
  is_active?: "true" | "false";
  search?: string;
  limit?: number;
  offset?: number;
}

const user = (id: string) => `${BASE}/users/${encodeURIComponent(id)}`;

export const listPlatformUsers = (params: PlatformUserQuery = {}, signal?: AbortSignal) =>
  request<PlatformUser[]>(`${BASE}/users`, { query: { ...params }, signal });

export const getPlatformUser = (id: string, signal?: AbortSignal) =>
  request<PlatformUserDetail>(user(id), { signal });

/** Activate or deactivate an Organisation Admin. Deactivation ends the user's sessions immediately. */
export const setPlatformUserStatus = (id: string, isActive: boolean) =>
  request<PlatformUser>(user(id), { method: "PATCH", body: { is_active: isActive } });

/** A tenant user's project access across their organisation (404 for unknown or Super Admin accounts). */
export const getPlatformUserProjects = (id: string, signal?: AbortSignal) =>
  request<UserProjectAccess>(`${user(id)}/projects`, { signal });

// ---------------------------------------------------------------- Organisation Admin invitations (2026-11-25)

/** GET /platform/invitations row: an Organisation Admin invitation with its organisation. */
export interface PlatformInvitation extends Invitation {
  /** Name given when the invitation was created (optional). */
  full_name?: string | null;
  organization_name: string;
  organization_slug: string;
  invited_by_email: string | null;
}

export interface PlatformInvitationQuery {
  organization_id?: string;
  status?: InvitationStatus;
}

const invitation = (id: string) => `${BASE}/invitations/${encodeURIComponent(id)}`;

/** Organisation Admin invitations across organisations, newest first. */
export const listPlatformInvitations = (params: PlatformInvitationQuery = {}, signal?: AbortSignal) =>
  request<PlatformInvitation[]>(`${BASE}/invitations`, { query: { ...params }, signal });

/** New link + fresh expiry on the same id; same 409/429 rules as the organisation route. */
export const resendPlatformInvitation = (id: string) =>
  request<InvitationCreated>(`${invitation(id)}/resend`, { method: "POST" });

export const revokePlatformInvitation = (id: string) =>
  request<Invitation>(`${invitation(id)}/revoke`, { method: "POST" });
