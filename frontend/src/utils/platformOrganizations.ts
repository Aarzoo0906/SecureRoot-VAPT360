/**
 * Organisation management helpers for the Super Admin console (2026-11-26):
 * search and status filter, create-form validation (mirrors the backend's
 * OrganizationCreate / InvitationCreate), duplicate detection, the honest
 * wording of an invitation result, and per-organisation platform activity.
 * Pure, so it runs under `node --test`; the backend remains the authority.
 */
import { ApiError, type FieldErrors } from "../services/api.ts";
import type { AuditEvent } from "../services/auditEvents.ts";
import type { InvitationCreated, OrganizationStatus } from "../services/organization.ts";
import { emailError, slugError, suggestSlug } from "./organization.ts";

export { suggestSlug };

// ---------------------------------------------------------------- search and filter

export type OrganizationStatusFilter = "" | OrganizationStatus;

export interface OrganizationFilters {
  search: string;
  status: OrganizationStatusFilter;
}

export const EMPTY_ORGANIZATION_FILTERS: OrganizationFilters = { search: "", status: "" };

export const ORGANIZATION_STATUS_OPTIONS: ReadonlyArray<{ value: OrganizationStatus; label: string }> = [
  { value: "active", label: "Active" },
  { value: "suspended", label: "Suspended" },
];

export const organizationStatusLabel = (status: string): string =>
  status === "active" ? "Active" : status === "suspended" ? "Suspended" : status;

export const hasOrganizationFilters = (f: OrganizationFilters): boolean => Boolean(f.search.trim() || f.status);

interface Searchable {
  name: string;
  slug: string;
  status: string;
  contact_email?: string | null;
}

/** Case-insensitive match on name, slug or contact e-mail, plus the status filter; sorted by name. */
export function filterOrganizations<O extends Searchable>(rows: readonly O[], filters: OrganizationFilters): O[] {
  const q = filters.search.trim().toLowerCase();
  return rows
    .filter((o) => !filters.status || o.status === filters.status)
    .filter((o) => !q || o.name.toLowerCase().includes(q) || o.slug.toLowerCase().includes(q)
      || (o.contact_email ?? "").toLowerCase().includes(q))
    .sort((a, b) => a.name.localeCompare(b.name) || a.slug.localeCompare(b.slug));
}

export function organizationCountSummary(shown: number, total: number, filtered: boolean): string {
  const noun = total === 1 ? "organisation" : "organisations";
  return filtered ? `${shown} of ${total} ${noun} match` : `${total} ${noun}`;
}

// ---------------------------------------------------------------- create form

export const NAME_MAX = 200;
export const SLUG_MAX = 63;
export const FULL_NAME_MAX = 150;

export interface OrganizationDraft {
  name: string;
  slug: string;
  contactEmail: string;
}

interface Existing {
  name: string;
  slug: string;
}

export const DUPLICATE_SLUG = "An organisation with this identifier already exists. Choose another.";
export const DUPLICATE_NAME = "An organisation with this name already exists.";

/**
 * Field errors for step 1 (keys match the API's field names so server 422s
 * land on the same fields). `existing` lets the form flag a duplicate before
 * the request; the server's 409 is still handled (duplicateFieldErrors).
 */
export function validateOrganizationDraft(draft: OrganizationDraft, existing: readonly Existing[] = []): FieldErrors {
  const errors: FieldErrors = {};
  const name = draft.name.trim();
  const slug = draft.slug.trim().toLowerCase();
  if (!name) errors.name = "Enter the organisation name.";
  else if (name.length > NAME_MAX) errors.name = `Use at most ${NAME_MAX} characters.`;
  else if (existing.some((o) => o.name.trim().toLowerCase() === name.toLowerCase())) errors.name = DUPLICATE_NAME;
  const s = slugError(slug);
  if (s) errors.slug = slug ? s : "Enter an identifier.";
  else if (existing.some((o) => o.slug === slug)) errors.slug = DUPLICATE_SLUG;
  if (draft.contactEmail.trim()) {
    const e = emailError(draft.contactEmail);
    if (e) errors.contact_email = e;
  }
  return errors;
}

/** The request body for POST /platform/organizations (empty contact e-mail is not sent). */
export function organizationCreateBody(draft: OrganizationDraft): { name: string; slug: string; contact_email?: string } {
  const contact = draft.contactEmail.trim();
  return { name: draft.name.trim(), slug: draft.slug.trim().toLowerCase(), ...(contact ? { contact_email: contact } : {}) };
}

/** Server answer for a create: 422 → its field errors; 409 (duplicate slug) → a slug field error; else null. */
export function organizationCreateFieldErrors(error: unknown): FieldErrors | null {
  if (!(error instanceof ApiError)) return null;
  if (error.isValidation && Object.keys(error.fieldErrors).length) return error.fieldErrors;
  if (error.status === 409) {
    const detail = (error.detail ?? "").toLowerCase();
    if (detail.includes("name") && !detail.includes("slug")) return { name: DUPLICATE_NAME };
    return { slug: DUPLICATE_SLUG };
  }
  return null;
}

// ---------------------------------------------------------------- Organisation Admin invitation

export interface InviteDraft {
  email: string;
  fullName: string;
}

export function validateInviteDraft(draft: InviteDraft): FieldErrors {
  const errors: FieldErrors = {};
  const e = emailError(draft.email);
  if (e) errors.email = e;
  if (draft.fullName.trim().length > FULL_NAME_MAX) errors.full_name = `Use at most ${FULL_NAME_MAX} characters.`;
  return errors;
}

/** 409 wording from the invitation route, attached to the field it concerns. */
export function inviteErrorFields(error: unknown): { fields: FieldErrors; message: string | null } {
  if (!(error instanceof ApiError)) return { fields: {}, message: error instanceof Error ? error.message : "The invitation was not created." };
  if (error.isValidation && Object.keys(error.fieldErrors).length) return { fields: error.fieldErrors, message: null };
  if (error.status === 409) {
    const detail = error.detail ?? "This conflicts with the current state.";
    if (/suspended/i.test(detail)) return { fields: {}, message: "The organisation is suspended. Activate it before inviting its administrator." };
    return { fields: { email: detail }, message: null };
  }
  if (error.status === 429) return { fields: {}, message: "Too many invitations in a short time; try again later." };
  if (error.status === 403) return { fields: {}, message: "Your role cannot invite administrators." };
  return { fields: {}, message: error.message || "The invitation was not created." };
}

export const NO_EMAIL_SENT =
  "No email was sent (email delivery is not configured). Share this development/testing link with the administrator:";

export interface InviteResultView {
  emailed: boolean;
  /** Headline: never claims an e-mail when `emailed` is false. */
  message: string;
  /** Development/testing link to share by hand, when the server returned one and nothing was e-mailed. */
  devUrl: string | null;
  toast: { kind: "success" | "info"; title: string; detail: string };
}

export function inviteResultView(created: Pick<InvitationCreated, "emailed" | "dev_invite_url"> & { invitation: { email: string } }): InviteResultView {
  const email = created.invitation.email;
  if (created.emailed) {
    return {
      emailed: true, devUrl: null,
      message: `An invitation e-mail was sent to ${email}.`,
      toast: { kind: "success", title: "Invitation e-mailed", detail: email },
    };
  }
  if (created.dev_invite_url) {
    return {
      emailed: false, devUrl: created.dev_invite_url,
      message: NO_EMAIL_SENT,
      toast: { kind: "info", title: "Invitation created; no email sent", detail: "Copy the development/testing link and share it manually." },
    };
  }
  return {
    emailed: false, devUrl: null,
    message: `The invitation for ${email} was created, but no email was sent and the server returned no link. Use Resend once email delivery is configured.`,
    toast: { kind: "info", title: "Invitation created; no email sent", detail: email },
  };
}

// ---------------------------------------------------------------- status change

export interface StatusChangeCopy {
  next: OrganizationStatus;
  title: string;
  confirmLabel: string;
  body: string;
  tone: "danger" | "default";
  success: string;
}

export function statusChangeCopy(org: { name: string; status: string }): StatusChangeCopy {
  if (org.status === "active") {
    return {
      next: "suspended", tone: "danger", confirmLabel: "Suspend", success: "Organisation suspended",
      title: `Suspend ${org.name}?`,
      body: "Suspended organisations block sign-in: none of its users can sign in and their current sessions end. Its data is kept and becomes available again when you activate it.",
    };
  }
  return {
    next: "active", tone: "default", confirmLabel: "Activate", success: "Organisation activated",
    title: `Activate ${org.name}?`,
    body: "Its users can sign in again.",
  };
}

// ---------------------------------------------------------------- per-organisation platform activity

const ORG_KEYS = ["organization_id", "target_organization_id"] as const;

/** Platform audit events whose metadata names this organisation, newest first. */
export function organizationActivity<E extends Pick<AuditEvent, "metadata" | "occurred_at">>(events: readonly E[], organizationId: string, max = 20): E[] {
  if (!organizationId) return [];
  return events
    .filter((e) => {
      const m = e.metadata;
      return m !== null && typeof m === "object" && ORG_KEYS.some((k) => m[k] === organizationId);
    })
    .sort((a, b) => b.occurred_at.localeCompare(a.occurred_at))
    .slice(0, max);
}

/** Open invitations first, then newest. */
export function sortOrgInvitations<I extends { status: string; created_at: string }>(rows: readonly I[]): I[] {
  return [...rows].sort((a, b) => Number(b.status === "open") - Number(a.status === "open") || b.created_at.localeCompare(a.created_at));
}
