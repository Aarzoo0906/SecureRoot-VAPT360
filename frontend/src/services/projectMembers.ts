/**
 * Project membership (Day 28). Admin-only on the server; the UI hides the
 * panel for other roles, but the backend is the boundary.
 * Shapes mirror backend/app/schemas/project_member.py.
 */
import { request } from "./api.ts";
import type { UserRole } from "./auth.ts";

export type MemberRole = "analyst" | "viewer";

export interface ProjectMember {
  id: string;
  project_id: string;
  user_id: string;
  user_email: string;
  user_full_name: string;
  user_global_role: UserRole;
  user_is_active: boolean;
  role: MemberRole;
  effective_role: MemberRole;
  origin: "backfill" | "manual" | "invitation";
  created_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface DirectoryUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
}

const base = (projectId: string) => `/api/v1/projects/${encodeURIComponent(projectId)}/members`;

export const listMembers = (projectId: string, signal?: AbortSignal) => request<ProjectMember[]>(base(projectId), { signal });

export const addMember = (projectId: string, userId: string, role: MemberRole) =>
  request<ProjectMember>(base(projectId), { method: "POST", body: { user_id: userId, role } });

export const changeMemberRole = (projectId: string, userId: string, role: MemberRole) =>
  request<ProjectMember>(`${base(projectId)}/${encodeURIComponent(userId)}`, { method: "PATCH", body: { role } });

export const removeMember = (projectId: string, userId: string) =>
  request<void>(`${base(projectId)}/${encodeURIComponent(userId)}`, { method: "DELETE" });

/** Admin-only user directory (GET /users). */
export const listUsers = (signal?: AbortSignal) => request<DirectoryUser[]>("/api/v1/users", { query: { limit: 200 }, signal });
