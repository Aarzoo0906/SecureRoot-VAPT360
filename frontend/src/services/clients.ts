/**
 * Clients and projects: typed wrappers over the existing backend endpoints.
 *
 * Backend contract (app/api/routes/clients.py, schemas/client.py,
 * services/client_service.py — the source of truth):
 *
 *   GET    /api/v1/clients?limit(1..200, default 50)&offset   analyst, admin → Client[] (no total)
 *   POST   /api/v1/clients                                   admin → 201 Client; 409 name taken (case-insensitive)
 *   GET    /api/v1/clients/{id}                              analyst, admin → Client; 404
 *   PATCH  /api/v1/clients/{id}                              admin → Client; only sent fields change,
 *                                                             explicit null clears; 422 if no field; 409 name taken
 *   DELETE /api/v1/clients/{id}                              admin → 204; 409 "Client has N project(s)…"; 404
 *   GET    /api/v1/clients/{id}/projects                     analyst, admin → Project[]
 *   GET    /api/v1/projects/{id}                             analyst, admin → Project
 *
 * Validation (422, field-level): name 1–200 chars, not blank; industry ≤100;
 * contact_name ≤150; contact_email valid e-mail ≤255; notes ≤10 000;
 * website http(s) URL ≤255 without credentials; phone ≤32 (digits, spaces,
 * + - ( ) ., at least 5 digits); country, city ≤100; description ≤5 000;
 * status one of active | prospect | inactive (default active, cannot be
 * cleared). Unknown fields are rejected (`extra="forbid"`). Viewers get 403 from every route.
 * The list is ordered by name and has no server-side search.
 */
// `.ts` extension on purpose: lets Node's test runner import this module directly (Vite resolves it too).
import { request } from "./api.ts";

export interface Client {
  id: string;
  name: string;
  industry: string | null;
  contact_name: string | null;
  contact_email: string | null;
  notes: string | null;
  website: string | null;
  phone: string | null;
  country: string | null;
  city: string | null;
  description: string | null;
  status: ClientStatus;
  created_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export type ClientStatus = "active" | "prospect" | "inactive";
export type ClientStatusLabel = "Active" | "Prospect" | "Inactive";
export const CLIENT_STATUSES: readonly ClientStatus[] = ["active", "prospect", "inactive"];
export const clientStatusLabel: Record<ClientStatus, ClientStatusLabel> = {
  active: "Active", prospect: "Prospect", inactive: "Inactive",
};

export type ProjectStatus = "planning" | "active" | "on_hold" | "completed" | "archived";
export type ProjectType = "web_application" | "api" | "network" | "mobile_application" | "cloud" | "infrastructure" | "other";
export type ProjectPriority = "low" | "medium" | "high" | "critical";

export interface Project {
  id: string;
  client_id: string;
  name: string;
  code: string | null;
  project_type: ProjectType | null;
  priority: ProjectPriority;
  description: string | null;
  status: ProjectStatus;
  start_date: string | null;
  end_date: string | null;
  created_by_id: string | null;
  created_at: string;
  updated_at: string;
  /** The caller's effective access; filled by GET /projects/{id} only (lists return null). */
  my_access?: "read" | "write" | null;
}

/** Display labels; the union matches what StatusBadge can render. */
export type ProjectStatusLabel = "Planning" | "Active" | "On hold" | "Completed" | "Archived";
export const projectStatusLabel: Record<ProjectStatus, ProjectStatusLabel> = {
  planning: "Planning", active: "Active", on_hold: "On hold", completed: "Completed", archived: "Archived",
};

export interface ListParams {
  limit?: number;
  offset?: number;
}

/** Body of POST /clients (mirrors `ClientCreate`). */
export interface ClientCreate {
  name: string;
  industry?: string | null;
  contact_name?: string | null;
  contact_email?: string | null;
  notes?: string | null;
  website?: string | null;
  phone?: string | null;
  country?: string | null;
  city?: string | null;
  description?: string | null;
  status?: ClientStatus;
}

/** Body of PATCH /clients/{id}: only the keys present are changed; `null` clears a field. */
export type ClientUpdate = Partial<ClientCreate>;

/** Largest page the backend allows. */
export const MAX_CLIENT_PAGE = 200;

const BASE = "/api/v1/clients";
const path = (clientId: string) => `${BASE}/${encodeURIComponent(clientId)}`;

export const listClients = (params: ListParams = {}, signal?: AbortSignal) =>
  request<Client[]>(BASE, { query: { ...params }, signal });

export const getClient = (clientId: string, signal?: AbortSignal) =>
  request<Client>(path(clientId), { signal });

export const createClient = (body: ClientCreate) =>
  request<Client>(BASE, { method: "POST", body });

export const updateClient = (clientId: string, body: ClientUpdate) =>
  request<Client>(path(clientId), { method: "PATCH", body });

/** Resolves to undefined on 204; throws ApiError 409 when the client still owns projects. */
export const deleteClient = (clientId: string) =>
  request<void>(path(clientId), { method: "DELETE" });

export const listClientProjects = (clientId: string, params: ListParams = {}, signal?: AbortSignal) =>
  request<Project[]>(`/api/v1/clients/${encodeURIComponent(clientId)}/projects`, { query: { ...params }, signal });

export const getProject = (projectId: string, signal?: AbortSignal) =>
  request<Project>(`/api/v1/projects/${encodeURIComponent(projectId)}`, { signal });
