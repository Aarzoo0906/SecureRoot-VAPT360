/**
 * Pure helpers for the Clients page (no React, no DOM) so they can be unit
 * tested: client-side search over a loaded page, form validation that
 * mirrors the backend rules, and the PATCH diff.
 */
import type { Client, ClientCreate, ClientUpdate } from "../services/clients";

/** What the form edits. Strings only; empty means "not set". */
export interface ClientFormValues {
  name: string;
  industry: string;
  contact_name: string;
  contact_email: string;
  notes: string;
}

export type ClientFormErrors = Partial<Record<keyof ClientFormValues, string>>;

export const EMPTY_CLIENT_FORM: ClientFormValues = { name: "", industry: "", contact_name: "", contact_email: "", notes: "" };

/** Same limits as backend/app/schemas/client.py. */
export const CLIENT_LIMITS = { name: 200, industry: 100, contact_name: 150, contact_email: 255, notes: 10_000 } as const;

// Deliberately loose: the backend's EmailStr is the authority; this only
// catches obvious slips before a round trip.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const formFromClient = (client: Client): ClientFormValues => ({
  name: client.name,
  industry: client.industry ?? "",
  contact_name: client.contact_name ?? "",
  contact_email: client.contact_email ?? "",
  notes: client.notes ?? "",
});

/** Client-side validation mirroring the backend; returns {} when valid. */
export function validateClientForm(values: ClientFormValues): ClientFormErrors {
  const errors: ClientFormErrors = {};
  const name = values.name.trim();
  if (!name) errors.name = "Client name is required.";
  else if (name.length > CLIENT_LIMITS.name) errors.name = `Client name must be at most ${CLIENT_LIMITS.name} characters.`;
  if (values.industry.trim().length > CLIENT_LIMITS.industry) errors.industry = `Industry must be at most ${CLIENT_LIMITS.industry} characters.`;
  if (values.contact_name.trim().length > CLIENT_LIMITS.contact_name) errors.contact_name = `Contact name must be at most ${CLIENT_LIMITS.contact_name} characters.`;
  const email = values.contact_email.trim();
  if (email && !EMAIL.test(email)) errors.contact_email = "Enter a valid e-mail address.";
  else if (email.length > CLIENT_LIMITS.contact_email) errors.contact_email = `E-mail must be at most ${CLIENT_LIMITS.contact_email} characters.`;
  if (values.notes.length > CLIENT_LIMITS.notes) errors.notes = `Notes must be at most ${CLIENT_LIMITS.notes.toLocaleString()} characters.`;
  return errors;
}

const orNull = (value: string): string | null => (value.trim() ? value.trim() : null);

/** POST body: trimmed values, empty optional fields omitted. */
export function toCreateBody(values: ClientFormValues): ClientCreate {
  const body: ClientCreate = { name: values.name.trim() };
  for (const key of ["industry", "contact_name", "contact_email", "notes"] as const) {
    const v = orNull(values[key]);
    if (v !== null) body[key] = v;
  }
  return body;
}

/**
 * PATCH body: only the fields whose value differs from the stored client.
 * A field cleared in the form is sent as `null` (the backend's "clear").
 * Returns {} when nothing changed, so the caller can skip the request.
 */
export function toUpdateBody(original: Client, values: ClientFormValues): ClientUpdate {
  const body: ClientUpdate = {};
  const name = values.name.trim();
  if (name !== original.name) body.name = name;
  for (const key of ["industry", "contact_name", "contact_email", "notes"] as const) {
    const next = orNull(values[key]);
    if (next !== (original[key] ?? null)) body[key] = next;
  }
  return body;
}

/** Case-insensitive substring match over name, industry, contact name and e-mail. */
export function filterClients(clients: readonly Client[], query: string): Client[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...clients];
  return clients.filter((c) =>
    [c.name, c.industry, c.contact_name, c.contact_email].some((v) => v?.toLowerCase().includes(q)),
  );
}

/** Message for a failed client mutation, by status. Never the raw server text for 5xx. */
export function clientErrorMessage(status: number | null, detail: string | null, action: "create" | "update" | "delete"): string {
  switch (status) {
    case 400: return "The request was not valid. Check the form and try again.";
    case 401: return "Your session has expired. Please sign in again.";
    case 403: return "You do not have permission to manage clients. Only administrators can create, edit or delete them.";
    case 404: return "This client no longer exists. The list will refresh.";
    case 409:
      return action === "delete"
        ? `This client cannot be deleted because associated records exist${detail ? `: ${detail.toLowerCase()}.` : ". Delete or archive its projects first."}`
        : "A client with this name already exists. Client names are unique, ignoring case.";
    case 422: return detail ?? "Some fields are not valid.";
    case null: return "Could not reach the server. Check your connection and try again.";
    default:
      return status >= 500 ? "The server could not complete the request. Please try again later." : (detail ?? `Request failed (${status}).`);
  }
}
