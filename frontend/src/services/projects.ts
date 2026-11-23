/**
 * Projects: typed wrappers over the backend (source of truth:
 * app/api/routes/projects.py, routes/clients.py, schemas/project.py,
 * services/project_service.py).
 *
 *   POST   /api/v1/clients/{client_id}/projects   admin → 201 Project
 *          body ProjectCreate {name, code?, project_type?, priority?=medium, description?, status?=planning,
 *                              start_date?, end_date?}
 *          code: optional, 2–50 letters/digits/-/_, stored upper-case, unique across ALL projects
 *          (409 "A project with this code already exists"); project_type and priority are enums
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
import {
  listClientProjects, projectStatusLabel, type Project, type ProjectPriority, type ProjectStatus, type ProjectStatusLabel, type ProjectType,
} from "./clients.ts";

export { listClientProjects, projectStatusLabel };
export type { Project, ProjectPriority, ProjectStatus, ProjectStatusLabel, ProjectType };

export const PROJECT_STATUSES: readonly ProjectStatus[] = ["planning", "active", "on_hold", "completed", "archived"];

/** What each lifecycle status means, for the form hint. */
export const projectStatusHint: Record<ProjectStatus, string> = {
  planning: "Being scoped; no testing yet.",
  active: "Testing is under way.",
  on_hold: "Paused; nothing new should be scanned.",
  completed: "Testing finished; reporting or closed.",
  archived: "Retired; kept for history.",
};

/**
 * Selectable project types. "cloud" is retired (VAPT360 covers web, API,
 * mobile and network only); it stays in `ProjectType` and the label maps so
 * historical projects still display, but it is never offered in forms.
 */
export const PROJECT_TYPES: readonly ProjectType[] = [
  "web_application", "api", "network", "mobile_application", "infrastructure", "other",
];
export const projectTypeLabel: Record<ProjectType, string> = {
  web_application: "Web Application Security Assessment",
  api: "API Security Assessment",
  network: "Network Security Assessment",
  mobile_application: "Mobile Application Security Assessment",
  cloud: "Cloud Security Assessment (retired)",
  infrastructure: "Infrastructure Security Assessment",
  other: "Other",
};
/** Compact label for tables. */
export const projectTypeShortLabel: Record<ProjectType, string> = {
  web_application: "Web app", api: "API", network: "Network", mobile_application: "Mobile app",
  cloud: "Cloud (retired)", infrastructure: "Infrastructure", other: "Other",
};

export const PROJECT_PRIORITIES: readonly ProjectPriority[] = ["low", "medium", "high", "critical"];
export const projectPriorityLabel: Record<ProjectPriority, string> = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

/** Body of POST /clients/{id}/projects (mirrors `ProjectCreate`). */
export interface ProjectCreate {
  name: string;
  code?: string | null;
  project_type?: ProjectType | null;
  priority?: ProjectPriority;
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
