/**
 * User → project overview (2026-11-25): who may see it, the summary line,
 * and how an explicit assignment is shown. Pure, so it runs under
 * `node --test` (userProjects.test.ts).
 *
 * Source of truth: GET /organization/users/{id}/projects (Organisation Admin,
 * own organisation) and GET /platform/users/{id}/projects (Super Admin).
 *
 * Organisation Admins reach EVERY project of their organisation through their
 * account role; that is organisation-level access, never listed as
 * memberships. Analysts and Viewers reach only the projects they are assigned
 * to, and never with more than their account role allows (`effective_role`).
 */
import type { AssignmentProjectStatus, UserProjectAccess, UserProjectAssignment } from "../services/organization.ts";
import { roleLabel } from "./roles.ts";

export type UserProjectsScope = "organization" | "platform";

/** Organisation scope: Organisation Admin only. Platform scope: Super Admin only. */
export function canViewUserProjects(currentRole: string | null | undefined, scope: UserProjectsScope): boolean {
  return scope === "organization" ? currentRole === "admin" : currentRole === "super_admin";
}

export const PROJECT_STATUS_LABELS: Readonly<Record<AssignmentProjectStatus, "Planning" | "Active" | "On hold" | "Completed" | "Archived">> = {
  planning: "Planning", active: "Active", on_hold: "On hold", completed: "Completed", archived: "Archived",
};

/** Known statuses get their label; anything else is shown as sent, never guessed. */
export function projectStatusText(status: string): string {
  return (PROJECT_STATUS_LABELS as Record<string, string>)[status] ?? status;
}

export const NO_ASSIGNMENTS = "No project assignments.";
export const LIMITED_HINT = "limited by account role";

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** One line describing how the user reaches projects. */
export function userProjectsSummary(access: Pick<UserProjectAccess, "organization_wide_access" | "organization_project_count" | "organization_name" | "assignments">): string {
  if (access.organization_wide_access) {
    const n = access.organization_project_count;
    if (n === 0) return `No projects in ${access.organization_name} yet; new projects are reachable through the Organisation Admin role`;
    return `All ${plural(n, "project", "projects")} in ${access.organization_name} through the Organisation Admin role`;
  }
  const n = access.assignments.length;
  return n === 0 ? NO_ASSIGNMENTS : `Assigned to ${plural(n, "project", "projects")}`;
}

export const originLabel = (origin: string): string =>
  origin === "manual" ? "Manual" : origin === "backfill" ? "Migrated" : origin === "invitation" ? "Invitation" : origin;

/**
 * Platform scope (Super Admin): project names and codes are tenant data and are
 * never shown, even if a response carried them. Rows are labelled by UUID.
 */
export const PLATFORM_NAMES_HIDDEN = "Project names and codes are tenant data and are not shown at platform level.";

/** Fallback label from the project UUID: clearly an identifier, never a guessed name. */
export const projectIdLabel = (projectId: string): string => `Project ID ${projectId.slice(0, 8)}`;

export interface AssignmentRow {
  key: string;
  projectId: string;
  /** Null when hidden (platform scope) or not sent. */
  projectName: string | null;
  projectCode: string | null;
  /** True when the row is labelled by UUID because no name may be shown. */
  nameHidden: boolean;
  /** "Name (CODE)", the name, or "Project ID 1a2b3c4d" when no name may be shown. */
  projectLabel: string;
  organizationName: string;
  status: string;
  statusLabel: string;
  projectRoleLabel: string;
  effectiveRoleLabel: string;
  /** The membership grants more than the account role allows, so the account role wins. */
  limited: boolean;
  originLabel: string;
  assignedAt: string;
}

export function toAssignmentRow(a: UserProjectAssignment, scope: UserProjectsScope = "organization"): AssignmentRow {
  const name = scope === "platform" ? null : a.project_name || null;
  const code = scope === "platform" || !name ? null : a.project_code || null;
  return {
    key: a.project_id,
    projectId: a.project_id,
    projectName: name,
    projectCode: code,
    nameHidden: name === null,
    projectLabel: name === null ? projectIdLabel(a.project_id) : code ? `${name} (${code})` : name,
    organizationName: a.organization_name,
    status: a.project_status,
    statusLabel: projectStatusText(a.project_status),
    projectRoleLabel: roleLabel(a.project_role),
    effectiveRoleLabel: roleLabel(a.effective_role),
    limited: a.project_role !== a.effective_role,
    originLabel: originLabel(a.origin),
    assignedAt: a.assigned_at,
  };
}

/**
 * Organisation, then project name (case-insensitive), then code, then id; does
 * not mutate. In platform scope names and codes are ignored, so the order
 * never depends on (or hints at) them.
 */
export function sortAssignments<A extends UserProjectAssignment>(rows: readonly A[], scope: UserProjectsScope = "organization"): A[] {
  const named = scope !== "platform";
  return [...rows].sort((x, y) =>
    x.organization_name.localeCompare(y.organization_name, undefined, { sensitivity: "base" })
    || (named ? (x.project_name ?? "").localeCompare(y.project_name ?? "", undefined, { sensitivity: "base" }) : 0)
    || (named ? (x.project_code ?? "").localeCompare(y.project_code ?? "") : 0)
    || x.project_id.localeCompare(y.project_id));
}

/** Rows to show as explicit assignments. Organisation-wide access is never listed as memberships. */
export function assignmentRows(access: Pick<UserProjectAccess, "organization_wide_access" | "assignments">,
                               scope: UserProjectsScope = "organization"): AssignmentRow[] {
  if (access.organization_wide_access) return [];
  return sortAssignments(access.assignments, scope).map((a) => toAssignmentRow(a, scope));
}

/** Cache key for useResource; empty id means "nothing selected". */
export const userProjectsKey = (scope: UserProjectsScope, userId: string | null | undefined): string =>
  `user-projects:${scope}:${userId ?? ""}`;
