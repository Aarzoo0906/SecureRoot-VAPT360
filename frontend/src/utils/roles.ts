/**
 * Roles → labels, home pages and page access (2026-11-23).
 *
 * Pure logic so it runs under `node --test`; navigation.ts and App.tsx use
 * it to decide what the sidebar shows and which pages render. The backend
 * enforces every rule again; this only keeps the UI honest.
 *
 *   super_admin  platform operator, no organisation, NO tenant data
 *   admin        Organisation Admin: tenant pages + organisation pages
 *   analyst      Security Analyst: tenant pages
 *   viewer       Viewer: tenant pages (read-only by the backend)
 */
import type { OrganisationPageKey, PageKey, PlatformPageKey } from "../types/index.ts";

export type AccountRole = "super_admin" | "admin" | "analyst" | "viewer";

export const ROLE_LABELS: Readonly<Record<AccountRole, string>> = {
  super_admin: "Super Admin",
  admin: "Organisation Admin",
  analyst: "Security Analyst",
  viewer: "Viewer",
};

/** Display label for any role string; unknown values are shown as-is, never guessed. */
export function roleLabel(role: string | null | undefined): string {
  if (!role) return "—";
  return (ROLE_LABELS as Record<string, string>)[role] ?? role;
}

/** One-line descriptions of the tenant roles (Team Members page). */
export const ROLE_DESCRIPTIONS: Readonly<Record<"admin" | "analyst" | "viewer", string>> = {
  admin: "Manages organisation, employees and settings.",
  analyst: "Can work on assigned security projects.",
  viewer: "Can view assigned projects and reports.",
};

/** Description for a tenant role; empty for anything else (never guessed). */
export function roleDescription(role: string | null | undefined): string {
  if (!role) return "";
  return (ROLE_DESCRIPTIONS as Record<string, string>)[role] ?? "";
}

/** Roles an Organisation Admin may assign or invite (never super_admin). */
export const TENANT_ROLES: readonly AccountRole[] = ["admin", "analyst", "viewer"];

export const PLATFORM_PAGES: readonly PlatformPageKey[] = ["platform-overview", "platform-organizations", "platform-audit", "system-health"];
export const ORGANISATION_PAGES: readonly OrganisationPageKey[] = ["organization-profile", "organization-users", "audit-activity", "notification-channels"];
const PUBLIC: ReadonlySet<string> = new Set(["home", "login", "register", "forgot-password", "reset-password", "accept-invitation"]);

export const isSuperAdmin = (role: string | null | undefined): boolean => role === "super_admin";
export const isOrgAdmin = (role: string | null | undefined): boolean => role === "admin";

/** Where a signed-in user lands. */
export const homePageFor = (role: string | null | undefined): PageKey =>
  isSuperAdmin(role) ? "platform-overview" : "dashboard";

/**
 * May this role open this page? Public pages are always allowed.
 * Super admins see only platform pages; tenant users never see them;
 * organisation pages are for Organisation Admins.
 */
export function canAccessPage(role: string | null | undefined, page: PageKey): boolean {
  if (PUBLIC.has(page)) return true;
  if (!role) return false;
  const platform = (PLATFORM_PAGES as readonly string[]).includes(page);
  if (isSuperAdmin(role)) return platform;
  if (platform) return false;
  if ((ORGANISATION_PAGES as readonly string[]).includes(page)) return isOrgAdmin(role);
  return role === "admin" || role === "analyst" || role === "viewer";
}

/** Keep only the groups/items a role may open; empty groups disappear. */
export function filterGroupsForRole<G extends { items: ReadonlyArray<{ key: PageKey }> }>(
  groups: readonly G[], role: string | null | undefined,
): G[] {
  return groups
    .map((g) => ({ ...g, items: g.items.filter((item) => canAccessPage(role, item.key)) }))
    .filter((g) => g.items.length > 0);
}
