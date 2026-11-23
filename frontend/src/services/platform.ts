/**
 * Platform operation (2026-11-23), Super Admin only — source of truth:
 * app/api/routes/platform.py. Aggregate counts and organisation lifecycle;
 * never an organisation's findings, assets or reports.
 */
import { request } from "./api.ts";
import type { AuditEvent } from "./auditEvents.ts";
import type { InvitationCreated, Organization, OrganizationStatus, OrgUser } from "./organization.ts";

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

/** Bootstrap a tenant: only the Organisation Admin role may be invited here. */
export const inviteOrganizationAdmin = (id: string, email: string) =>
  request<InvitationCreated>(`${org(id)}/invitations`, { method: "POST", body: { email, role: "admin" } });

export const listPlatformAuditEvents = (params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
  request<AuditEvent[]>(`${BASE}/audit-events`, { query: { ...params }, signal });
