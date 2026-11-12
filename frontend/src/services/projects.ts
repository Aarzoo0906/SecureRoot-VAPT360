/**
 * Projects: typed wrappers over the backend (source of truth:
 * app/api/routes/projects.py, routes/clients.py, schemas/project.py,
 * services/project_service.py).
 *
 *   POST   /api/v1/clients/{client_id}/projects   admin → 201 Project
 *          body ProjectCreate {name, description?, status?=planning, start_date?, end_date?}
 *          client comes from the URL only; a client_id in the body is 422 (extra=forbid)
 *          409 "A project with this name already exists for this client" (per client, case-insensitive)
 *          404 unknown client; 422 end_date < start_date
 *   GET    /api/v1/clients/{client_id}/projects?limit&offset   analyst, admin → Project[] (no total)
 *   GET    /api/v1/projects/{id}                   analyst, admin → Project; 404
 *   PATCH  /api/v1/projects/{id}                   admin → Project; only sent keys change, null clears;
 *          422 no field; 409 duplicate name; 409 "end_date must be on or after start_date"
 *          (checked against stored values); moving to another client is not supported
 *   DELETE /api/v1/projects/{id}                   admin → 204; 409 "Project has N asset(s), N scan job(s)
 *          and N authorization record(s); archive it instead of deleting"; 404
 *
 * There is NO global list endpoint: projects are reached through their client.
 * Dates are ISO calendar dates ("YYYY-MM-DD"), not timestamps.
 */
import { request } from "./api.ts";
import { listClientProjects, projectStatusLabel, type Project, type ProjectStatus, type ProjectStatusLabel } from "./clients.ts";

export { listClientProjects, projectStatusLabel };
export type { Project, ProjectStatus, ProjectStatusLabel };

export const PROJECT_STATUSES: readonly ProjectStatus[] = ["planning", "active", "on_hold", "completed", "archived"];

/** Body of POST /clients/{id}/projects (mirrors `ProjectCreate`). */
export interface ProjectCreate {
  name: string;
  description?: string | null;
  status?: ProjectStatus;
  start_date?: string | null;
  end_date?: string | null;
}

/** Body of PATCH /projects/{id}: only present keys change; `null` clears description/dates. */
export type ProjectUpdate = Partial<ProjectCreate>;

const BASE = "/api/v1/projects";
const path = (projectId: string) => `${BASE}/${encodeURIComponent(projectId)}`;

export const getProject = (projectId: string, signal?: AbortSignal) =>
  request<Project>(path(projectId), { signal });

export const createProject = (clientId: string, body: ProjectCreate) =>
  request<Project>(`/api/v1/clients/${encodeURIComponent(clientId)}/projects`, { method: "POST", body });

export const updateProject = (projectId: string, body: ProjectUpdate) =>
  request<Project>(path(projectId), { method: "PATCH", body });

/** Resolves to undefined on 204; throws ApiError 409 when assets, scans or authorizations exist. */
export const deleteProject = (projectId: string) =>
  request<void>(path(projectId), { method: "DELETE" });
