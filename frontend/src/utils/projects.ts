/**
 * Pure helpers for the Projects page (no React/DOM): form validation that
 * mirrors backend/app/schemas/project.py, request bodies, client-side
 * filtering and error-message mapping.
 */
import type { Project, ProjectCreate, ProjectStatus, ProjectUpdate } from "../services/projects";

export interface ProjectFormValues {
  name: string;
  description: string;
  status: ProjectStatus;
  start_date: string; // "YYYY-MM-DD" or ""
  end_date: string;
}

export type ProjectFormErrors = Partial<Record<keyof ProjectFormValues | "client_id", string>>;

export const EMPTY_PROJECT_FORM: ProjectFormValues = { name: "", description: "", status: "planning", start_date: "", end_date: "" };
export const PROJECT_LIMITS = { name: 200, description: 10_000 } as const;

const DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/;

/** True for a real calendar date in YYYY-MM-DD form (no roll-over like 2026-02-30). */
export function isValidDateString(value: string): boolean {
  const m = DATE_ONLY.exec(value);
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const probe = new Date(Date.UTC(y, mo - 1, d));
  return probe.getUTCFullYear() === y && probe.getUTCMonth() === mo - 1 && probe.getUTCDate() === d;
}

export const formFromProject = (p: Project): ProjectFormValues => ({
  name: p.name,
  description: p.description ?? "",
  status: p.status,
  start_date: p.start_date ?? "",
  end_date: p.end_date ?? "",
});

/** Mirrors ProjectCreate/ProjectUpdate: blank name, lengths, date shape, end ≥ start. */
export function validateProjectForm(values: ProjectFormValues, { requireClient = false, clientId = "" } = {}): ProjectFormErrors {
  const errors: ProjectFormErrors = {};
  if (requireClient && !clientId) errors.client_id = "Choose the client this project belongs to.";
  const name = values.name.trim();
  if (!name) errors.name = "Project name is required.";
  else if (name.length > PROJECT_LIMITS.name) errors.name = `Project name must be at most ${PROJECT_LIMITS.name} characters.`;
  if (values.description.length > PROJECT_LIMITS.description) errors.description = `Description must be at most ${PROJECT_LIMITS.description.toLocaleString()} characters.`;
  const start = values.start_date.trim();
  const end = values.end_date.trim();
  if (start && !isValidDateString(start)) errors.start_date = "Enter the start date as YYYY-MM-DD.";
  if (end && !isValidDateString(end)) errors.end_date = "Enter the end date as YYYY-MM-DD.";
  // ISO date strings compare correctly as strings once both are valid.
  if (start && end && !errors.start_date && !errors.end_date && end < start) errors.end_date = "End date must be on or after the start date.";
  return errors;
}

const orNull = (value: string): string | null => (value.trim() ? value.trim() : null);

/** POST body: empty optional fields omitted; status always sent (explicit is clearer than the default). */
export function toProjectCreateBody(values: ProjectFormValues): ProjectCreate {
  const body: ProjectCreate = { name: values.name.trim(), status: values.status };
  const description = orNull(values.description);
  if (description !== null) body.description = description;
  const start = orNull(values.start_date);
  if (start !== null) body.start_date = start;
  const end = orNull(values.end_date);
  if (end !== null) body.end_date = end;
  return body;
}

/** PATCH body: only changed fields; cleared optional fields become null. {} when unchanged. */
export function toProjectUpdateBody(original: Project, values: ProjectFormValues): ProjectUpdate {
  const body: ProjectUpdate = {};
  const name = values.name.trim();
  if (name !== original.name) body.name = name;
  if (values.status !== original.status) body.status = values.status;
  for (const key of ["description", "start_date", "end_date"] as const) {
    const next = orNull(values[key]);
    if (next !== (original[key] ?? null)) body[key] = next;
  }
  return body;
}

export interface ProjectFilters {
  query: string;
  status: ProjectStatus | "";
  clientId: string;
}

/** Case-insensitive search over name and description, optional status and client. */
export function filterProjects(projects: readonly Project[], filters: ProjectFilters, clientNames: ReadonlyMap<string, string> = new Map()): Project[] {
  const q = filters.query.trim().toLowerCase();
  return projects.filter((p) => {
    if (filters.status && p.status !== filters.status) return false;
    if (filters.clientId && p.client_id !== filters.clientId) return false;
    if (!q) return true;
    return [p.name, p.description, clientNames.get(p.client_id)].some((v) => v?.toLowerCase().includes(q));
  });
}

/** Sort by name within client name, so grouped listings read naturally. */
export function sortProjects(projects: readonly Project[], clientNames: ReadonlyMap<string, string>): Project[] {
  return [...projects].sort((a, b) =>
    (clientNames.get(a.client_id) ?? "").localeCompare(clientNames.get(b.client_id) ?? "") || a.name.localeCompare(b.name));
}

/** Messages by status for project mutations; 409 distinguishes the three backend conflicts by detail. */
export function projectErrorMessage(status: number | null, detail: string | null, action: "create" | "update" | "delete"): string {
  switch (status) {
    case 400: return "The request was not valid. Check the form and try again.";
    case 401: return "Your session has expired. Please sign in again.";
    case 403: return "You do not have permission to manage projects. Only administrators can create, edit or delete them.";
    case 404: return action === "create" ? "The selected client no longer exists." : "This project no longer exists. The list will refresh.";
    case 409: {
      const d = detail ?? "";
      if (/end_date/i.test(d)) return "End date must be on or after the start date (checked against the stored dates).";
      if (/already exists/i.test(d)) return "A project with this name already exists for this client. Names are unique per client, ignoring case.";
      return `This project cannot be deleted because associated records exist${d ? `: ${d.toLowerCase()}.` : ". Archive it instead."}`;
    }
    case 422: return detail ?? "Some fields are not valid.";
    case null: return "Could not reach the server. Check your connection and try again.";
    default:
      return status >= 500 ? "The server could not complete the request. Please try again later." : (detail ?? `Request failed (${status}).`);
  }
}

/** Short human date for ISO calendar dates; "—" when absent. */
export const formatDate = (value: string | null): string => {
  if (!value || !isValidDateString(value)) return "—";
  const [y, m, d] = value.split("-").map(Number);
  return new Date(y, m - 1, d).toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric" });
};
