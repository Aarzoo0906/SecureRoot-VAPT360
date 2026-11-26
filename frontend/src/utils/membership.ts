/**
 * Membership rules mirrored from backend/app/services/membership_service.py
 * (Day 28) so the form only offers what the server will accept.
 */
import type { UserRole } from "../services/auth.ts";
import type { DirectoryUser, MemberRole, ProjectMember } from "../services/projectMembers.ts";

/** Roles a user may hold as a member: never more than their global role; admins never. */
export function allowedMemberRoles(globalRole: UserRole): MemberRole[] {
  if (globalRole === "analyst") return ["analyst", "viewer"];
  if (globalRole === "viewer") return ["viewer"];
  return [];
}

/** Users who can still be added: active, not admin, not already a member. */
export function addableUsers(users: readonly DirectoryUser[], members: readonly ProjectMember[]): DirectoryUser[] {
  const taken = new Set(members.map((m) => m.user_id));
  return users.filter((u) => u.is_active && u.role !== "admin" && !taken.has(u.id))
    .sort((a, b) => a.email.localeCompare(b.email));
}

export const memberRoleLabel: Record<MemberRole, string> = { analyst: "Analyst (assess and manage findings)", viewer: "Viewer (read only)" };

export function originNote(m: Pick<ProjectMember, "origin">): string | null {
  return m.origin === "backfill" ? "Granted by the Day 28 migration backfill; review whether this access is needed." : null;
}

/** Platform (account-wide) role labels, shown next to the project role so the two are never confused. */
export const platformRoleLabel: Record<UserRole, string> = { admin: "Organisation Admin", analyst: "Security Analyst", viewer: "Viewer" };

/** One line per project role: what a member with it can do inside this project. */
export const memberRoleDescription: Record<MemberRole, string> = {
  analyst: "Can register assets, run approved scans, triage findings and comment.",
  viewer: "Can open the project and read assets, scans, findings and reports; cannot change anything.",
};

/** The default role when a person is picked: the highest one their platform role allows. */
export function defaultMemberRole(globalRole: UserRole): MemberRole | null {
  return allowedMemberRoles(globalRole)[0] ?? null;
}

/** Option text for the "Person to add" list: who they are and what their account can do. */
export const directoryOptionLabel = (u: DirectoryUser): string => `${u.full_name} — ${u.email} (${platformRoleLabel[u.role]})`;

/**
 * Why "Add member" is not available yet, or null when it is. Shown under the
 * form so a disabled button always explains itself.
 */
export function addMemberBlockedReason(opts: {
  directoryReady: boolean; candidates: number; selected: DirectoryUser | null; role: MemberRole | null; busy: boolean;
}): string | null {
  if (opts.busy) return "Saving…";
  if (!opts.directoryReady) return "Loading the user directory…";
  if (opts.candidates === 0)
    return "Everyone eligible is already a member. To add someone new, invite them from Team Members first; Organisation Admins already reach every project.";
  if (!opts.selected) return "Choose the person to add.";
  if (!opts.role || !allowedMemberRoles(opts.selected.role).includes(opts.role)) return "Choose a project role.";
  return null;
}
