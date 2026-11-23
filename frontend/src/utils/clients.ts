/**
 * Pure helpers for the Clients page (no React, no DOM) so they can be unit
 * tested: client-side search over a loaded page, form validation that
 * mirrors the backend rules, and the PATCH diff.
 */
import type { Client, ClientCreate, ClientStatus, ClientUpdate } from "../services/clients";

/** What the form edits. Strings only; empty means "not set". */
export interface ClientFormValues {
  name: string;
  industry: string;
  contact_name: string;
  contact_email: string;
  notes: string;
  website: string;
  phone: string;
  country: string;
  city: string;
  description: string;
  status: ClientStatus;
}

export type ClientFormErrors = Partial<Record<keyof ClientFormValues, string>>;

export const EMPTY_CLIENT_FORM: ClientFormValues = {
  name: "", industry: "", contact_name: "", contact_email: "", notes: "",
  website: "", phone: "", country: "", city: "", description: "", status: "active",
};

/** Optional text fields: empty in the form means "not set" (null on the server). */
const OPTIONAL_KEYS = ["industry", "contact_name", "contact_email", "notes", "website", "phone", "country", "city", "description"] as const;

/** Same limits as backend/app/schemas/client.py. */
export const CLIENT_LIMITS = {
  name: 200, industry: 100, contact_name: 150, contact_email: 255, notes: 10_000,
  website: 255, phone: 32, country: 100, city: 100, description: 5_000,
} as const;

// Deliberately loose: the backend's EmailStr is the authority; this only
// catches obvious slips before a round trip.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// Same rule as the backend: digits, spaces, + - ( ) . and at least 5 digits.
const PHONE = /^\+?[0-9 ()\-.]+$/;

/** True for a full http(s) address with a host and no embedded credentials. */
export function isValidWebsite(value: string): boolean {
  if (/\s/.test(value)) return false;
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:") && !!url.hostname && !url.username && !url.password;
  } catch {
    return false;
  }
}

/** Website as a safe link target, or null (only http/https are ever linked). */
export const websiteHref = (value: string | null): string | null => (value && isValidWebsite(value) ? value : null);

/** "City, Country", either part optional; null when neither is set. */
export const clientLocation = (client: Pick<Client, "city" | "country">): string | null =>
  [client.city, client.country].filter(Boolean).join(", ") || null;

export const formFromClient = (client: Client): ClientFormValues => ({
  name: client.name,
  industry: client.industry ?? "",
  contact_name: client.contact_name ?? "",
  contact_email: client.contact_email ?? "",
  notes: client.notes ?? "",
  website: client.website ?? "",
  phone: client.phone ?? "",
  country: client.country ?? "",
  city: client.city ?? "",
  description: client.description ?? "",
  status: client.status,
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
  const website = values.website.trim();
  if (website.length > CLIENT_LIMITS.website) errors.website = `Website must be at most ${CLIENT_LIMITS.website} characters.`;
  else if (website && !isValidWebsite(website)) errors.website = "Enter a full address starting with http:// or https://.";
  const phone = values.phone.trim();
  if (phone.length > CLIENT_LIMITS.phone) errors.phone = `Phone must be at most ${CLIENT_LIMITS.phone} characters.`;
  else if (phone && (!PHONE.test(phone) || (phone.match(/[0-9]/g)?.length ?? 0) < 5))
    errors.phone = "Use digits, spaces and + - ( ) . with at least 5 digits.";
  if (values.country.trim().length > CLIENT_LIMITS.country) errors.country = `Country must be at most ${CLIENT_LIMITS.country} characters.`;
  if (values.city.trim().length > CLIENT_LIMITS.city) errors.city = `City must be at most ${CLIENT_LIMITS.city} characters.`;
  if (values.description.length > CLIENT_LIMITS.description) errors.description = `Description must be at most ${CLIENT_LIMITS.description.toLocaleString()} characters.`;
  return errors;
}

const orNull = (value: string): string | null => (value.trim() ? value.trim() : null);

/** POST body: trimmed values, empty optional fields omitted; status always sent. */
export function toCreateBody(values: ClientFormValues): ClientCreate {
  const body: ClientCreate = { name: values.name.trim(), status: values.status };
  for (const key of OPTIONAL_KEYS) {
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
  if (values.status !== original.status) body.status = values.status;
  for (const key of OPTIONAL_KEYS) {
    const next = orNull(values[key]);
    if (next !== (original[key] ?? null)) body[key] = next;
  }
  return body;
}

/** Case-insensitive substring match over name, industry, contact, e-mail, phone, website, city and country. */
export function filterClients(clients: readonly Client[], query: string): Client[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...clients];
  return clients.filter((c) =>
    [c.name, c.industry, c.contact_name, c.contact_email, c.phone, c.website, c.city, c.country].some((v) => v?.toLowerCase().includes(q)),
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
