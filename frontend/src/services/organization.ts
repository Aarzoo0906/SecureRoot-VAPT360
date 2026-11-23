/**
 * Own organisation (2026-11-23) — source of truth: app/api/routes/organization.py,
 * app/schemas/organization.py. Reads are open to members; writes need the
 * Organisation Admin role (the backend enforces it).
 */
import { request } from "./api.ts";
import type { UserRole } from "./auth.ts";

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
}

export interface UserAdminUpdate {
  role?: UserRole;
  is_active?: boolean;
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

export const listOrganizationUsers = (signal?: AbortSignal) => request<OrgUser[]>(`${BASE}/users`, { signal });

/** 409 when an admin would demote or deactivate themselves. */
export const updateOrganizationUser = (userId: string, body: UserAdminUpdate) =>
  request<OrgUser>(`${BASE}/users/${encodeURIComponent(userId)}`, { method: "PATCH", body });

export const listInvitations = (signal?: AbortSignal) => request<Invitation[]>(`${BASE}/invitations`, { signal });

/** 409 for a duplicate open invitation, an existing account, or SMTP missing outside development. */
export const createInvitation = (email: string, role: UserRole) =>
  request<InvitationCreated>(`${BASE}/invitations`, { method: "POST", body: { email, role } });

export const revokeInvitation = (invitationId: string) =>
  request<Invitation>(`${BASE}/invitations/${encodeURIComponent(invitationId)}/revoke`, { method: "POST" });
