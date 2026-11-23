/**
 * Organisation administration helpers (2026-11-23): invitation badges, error
 * wording, form validation and safe display of audit metadata. Pure, so they
 * run under `node --test`. The backend remains the authority.
 */
import { ApiError } from "../services/api.ts";
import type { InvitationStatus } from "../services/organization.ts";

export type InvitationBadge = "Pending" | "Accepted" | "Revoked" | "Expired";

/** Server status → the existing StatusBadge styles ("open" reads as Pending). */
export const INVITATION_BADGE: Readonly<Record<InvitationStatus, InvitationBadge>> = {
  open: "Pending",
  accepted: "Accepted",
  revoked: "Revoked",
  expired: "Expired",
};

export function invitationBadge(status: string): InvitationBadge {
  return (INVITATION_BADGE as Record<string, InvitationBadge>)[status] ?? "Expired";
}

/** Only an open invitation can be revoked. */
export const canRevokeInvitation = (status: string): boolean => status === "open";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function emailError(value: string): string | null {
  const v = value.trim();
  if (!v) return "Enter an e-mail address.";
  if (v.length > 255 || !EMAIL.test(v)) return "Enter a valid e-mail address.";
  return null;
}

/** Organisation slug: lowercase letters, digits and hyphens, 1-63, no edge hyphen (mirrors OrganizationCreate). */
export function slugError(value: string): string | null {
  const v = value.trim();
  if (!v) return "Enter a slug.";
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(v)) return "Use 1-63 lowercase letters, digits or hyphens; no hyphen at the start or end.";
  return null;
}

/** "Acme Security Ltd." → "acme-security-ltd" (a suggestion; the user may edit it). */
export function suggestSlug(name: string): string {
  return name.toLowerCase().normalize("NFKD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63).replace(/-+$/g, "");
}

/** Wording for the conflicts the organisation endpoints return. */
export function adminErrorMessage(error: unknown, fallback = "The change was not saved."): string {
  if (error instanceof ApiError) {
    if (error.status === 403) return "Your role cannot make this change.";
    if (error.status === 409) return error.detail ?? "This conflicts with the current state (for example your own role or an existing invitation).";
    if (error.status === 404) return "This record no longer exists.";
    return error.message || fallback;
  }
  return error instanceof Error ? error.message : fallback;
}

// ---------------------------------------------------------------- audit metadata

const SECRET_KEY = /pass(word)?|secret|token|api[_-]?key|authorization|cookie|credential|private|hash|signature|session/i;
const MAX_VALUE_LENGTH = 200;

export interface MetadataRow {
  key: string;
  value: string;
}

/**
 * Audit metadata as flat key/value rows for display. Keys that look like
 * secrets are masked, nested values are flattened with dots, long values are
 * shortened; never a raw JSON dump.
 */
export function metadataRows(metadata: Record<string, unknown> | null | undefined, maxRows = 30): MetadataRow[] {
  const rows: MetadataRow[] = [];
  const visit = (prefix: string, value: unknown, depth: number) => {
    if (rows.length >= maxRows) return;
    const leafKey = prefix.split(".").pop() ?? prefix;
    if (SECRET_KEY.test(leafKey)) {
      rows.push({ key: prefix, value: "[hidden]" });
      return;
    }
    if (value !== null && typeof value === "object" && !Array.isArray(value) && depth < 3) {
      const entries = Object.entries(value as Record<string, unknown>);
      if (entries.length === 0) rows.push({ key: prefix, value: "—" });
      for (const [k, v] of entries) visit(prefix ? `${prefix}.${k}` : k, v, depth + 1);
      return;
    }
    rows.push({ key: prefix, value: displayValue(value) });
  };
  for (const [k, v] of Object.entries(metadata ?? {})) visit(k, v, 0);
  return rows;
}

function displayValue(value: unknown): string {
  let text: string;
  if (value === null || value === undefined) text = "—";
  else if (Array.isArray(value)) text = value.map((v) => (v !== null && typeof v === "object" ? "[object]" : String(v))).join(", ");
  else if (typeof value === "object") text = "[object]";
  else text = String(value);
  return text.length > MAX_VALUE_LENGTH ? `${text.slice(0, MAX_VALUE_LENGTH - 1)}…` : text;
}

/** Audit filter input: event types look like `user.login`; anything else is ignored. */
export const cleanEventType = (value: string): string => {
  const v = value.trim();
  return /^[A-Za-z0-9_.:-]{1,64}$/.test(v) ? v : "";
};
