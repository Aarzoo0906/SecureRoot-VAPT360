/**
 * Super Admin user management (2026-11-25): display, grouping, action gating,
 * confirmation wording, error wording and list-query building for
 * GET/PATCH /platform/users. Pure, so it runs under `node --test`.
 *
 * Rules mirrored from app/api/routes/platform.py (the backend enforces them
 * again): only a Super Admin may change a status, only Organisation Admins
 * are `manageable`, and the last active admin of an active organisation
 * cannot be deactivated (409).
 */
import { ApiError } from "../services/api.ts";
import type { PlatformUser, PlatformUserQuery, PlatformUserRole } from "../services/platform.ts";
import { adminErrorMessage } from "./organization.ts";
import { isSuperAdmin, roleLabel } from "./roles.ts";

// ---------------------------------------------------------------- display

export interface RoleDisplay {
  label: string;
  /** Organisation Admins are shown as a distinct badge; Analyst/Viewer as plain text. */
  isOrgAdmin: boolean;
  tone: "primary" | "info";
}

export function roleDisplay(role: string): RoleDisplay {
  const admin = role === "admin";
  return { label: roleLabel(role), isOrgAdmin: admin, tone: admin ? "primary" : "info" };
}

export const statusLabel = (isActive: boolean): "Active" | "Inactive" => (isActive ? "Active" : "Inactive");

const ROLE_RANK: Record<string, number> = { admin: 0, analyst: 1, viewer: 2 };
const rank = (role: string) => ROLE_RANK[role] ?? 9;

/** Organisation name, then Organisation Admins first, then name and e-mail. Does not mutate. */
export function sortPlatformUsers<U extends PlatformUser>(users: readonly U[]): U[] {
  return [...users].sort((a, b) =>
    a.organization_name.localeCompare(b.organization_name)
    || a.organization_id.localeCompare(b.organization_id)
    || rank(a.role) - rank(b.role)
    || a.full_name.localeCompare(b.full_name)
    || a.email.localeCompare(b.email));
}

export interface OrganizationGroup<U extends PlatformUser = PlatformUser> {
  organizationId: string;
  organizationName: string;
  organizationSlug: string;
  organizationStatus: string;
  users: U[];
  activeAdmins: number;
}

/** Users grouped by organisation, in the order of sortPlatformUsers. */
export function groupByOrganization<U extends PlatformUser>(users: readonly U[]): OrganizationGroup<U>[] {
  const groups = new Map<string, OrganizationGroup<U>>();
  for (const u of sortPlatformUsers(users)) {
    let g = groups.get(u.organization_id);
    if (!g) {
      g = { organizationId: u.organization_id, organizationName: u.organization_name, organizationSlug: u.organization_slug,
            organizationStatus: u.organization_status, users: [], activeAdmins: 0 };
      groups.set(u.organization_id, g);
    }
    g.users.push(u);
    if (u.role === "admin" && u.is_active) g.activeAdmins += 1;
  }
  return [...groups.values()];
}

// ---------------------------------------------------------------- actions

export type StatusAction = "deactivate" | "activate";

/**
 * Which status action to offer, or null for none. Only a Super Admin may act,
 * and only on a `manageable` account (an Organisation Admin); analysts and
 * viewers are managed by their Organisation Admin.
 */
export function statusActionFor(user: Pick<PlatformUser, "is_active" | "manageable" | "role">, currentUserRole: string | null | undefined): StatusAction | null {
  if (!isSuperAdmin(currentUserRole)) return null;
  if (!user.manageable || user.role !== "admin") return null;
  return user.is_active ? "deactivate" : "activate";
}

export const LAST_ADMIN_REASON =
  "This is the organisation's last active Organisation Admin. Activate or invite another Organisation Admin first.";

/** Why the offered action must stay disabled (shown next to the button), or null when it may proceed. */
export function statusActionBlockedReason(user: Pick<PlatformUser, "is_active" | "last_active_admin">, action: StatusAction | null): string | null {
  if (action === "deactivate" && user.is_active && user.last_active_admin) return LAST_ADMIN_REASON;
  return null;
}

export interface StatusConfirmation {
  title: string;
  body: string;
  confirmLabel: string;
  tone: "danger" | "default";
}

/** Wording for the ConfirmDialog before PATCH /platform/users/{id}. */
export function statusConfirmation(user: Pick<PlatformUser, "email" | "organization_name">, action: StatusAction): StatusConfirmation {
  if (action === "deactivate") {
    return {
      title: "Deactivate Organisation Admin?",
      body: `${user.email} (${user.organization_name}) will lose access immediately: all of their sessions end now and they cannot sign in until an account is reactivated. Their organisation's data is not changed.`,
      confirmLabel: "Deactivate",
      tone: "danger",
    };
  }
  return {
    title: "Activate Organisation Admin?",
    body: `${user.email} (${user.organization_name}) will be able to sign in again with their existing password.`,
    confirmLabel: "Activate",
    tone: "default",
  };
}

/** Toast title after a successful change. */
export const statusSuccessMessage = (updated: Pick<PlatformUser, "is_active">): string =>
  updated.is_active ? "Organisation Admin activated" : "Organisation Admin deactivated";

/** Wording for errors from the platform user endpoints. */
export function platformUserErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) {
      return error.detail
        ? `Not allowed: ${error.detail}`
        : "Not allowed: analysts and viewers are managed by their Organisation Admin, and Super Admins only through the operator CLI.";
    }
    if (error.status === 404) return "This user no longer exists.";
    if (error.status === 409) {
      return error.detail
        ?? "Refused: you cannot change your own account, and an active organisation must keep at least one active Organisation Admin.";
    }
    if (error.status === 422) return "The request was not valid. Only the account status can be changed here.";
  }
  return adminErrorMessage(error, "The status was not changed.");
}

/** Replace one row with the server's record; other rows are kept as they are. */
export function mergeUser<U extends PlatformUser>(rows: readonly U[], updated: PlatformUser): U[] {
  return rows.map((r) => (r.id === updated.id ? { ...r, ...updated } : r));
}

// ---------------------------------------------------------------- filters

export type StatusFilter = "" | "active" | "inactive";

export interface PlatformUserFilters {
  organizationId: string;
  role: "" | PlatformUserRole;
  status: StatusFilter;
  search: string;
}

export const EMPTY_FILTERS: PlatformUserFilters = { organizationId: "", role: "", status: "", search: "" };

const ROLES: readonly string[] = ["admin", "analyst", "viewer"];
const SAFE_ID = /^[A-Za-z0-9-]{1,64}$/;
export const SEARCH_MAX = 100;
export const LIST_LIMIT = 500;

/** UI filters → GET /platform/users query. Unknown values are dropped, never sent. */
export function buildPlatformUserQuery(filters: Partial<PlatformUserFilters>, limit = LIST_LIMIT): PlatformUserQuery {
  const query: PlatformUserQuery = { limit };
  const org = filters.organizationId?.trim();
  if (org && SAFE_ID.test(org)) query.organization_id = org;
  if (filters.role && ROLES.includes(filters.role)) query.role = filters.role;
  if (filters.status === "active") query.is_active = "true";
  else if (filters.status === "inactive") query.is_active = "false";
  const search = filters.search?.trim().slice(0, SEARCH_MAX);
  if (search) query.search = search;
  return query;
}

export const hasActiveFilters = (filters: PlatformUserFilters): boolean =>
  Boolean(filters.organizationId || filters.role || filters.status || filters.search.trim());

/** Stable resource key for useResource. */
export const platformUsersKey = (query: PlatformUserQuery): string =>
  `platform-users:${JSON.stringify([query.organization_id ?? "", query.role ?? "", query.is_active ?? "", query.search ?? "", query.limit ?? "", query.offset ?? ""])}`;
