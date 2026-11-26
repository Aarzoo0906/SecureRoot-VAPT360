/**
 * Invitation management (2026-11-25): status display, action gating,
 * confirmation and result wording, error wording, expiry text and the
 * GET /platform/invitations query. Shared by Team Members
 * (Organisation Admin) and Platform → Organisations (Super Admin). Pure, so
 * it runs under `node --test`; the backend enforces every rule again.
 *
 * Server rules mirrored here (app/services/identity_service.py):
 *  - "open" is pending; an open invitation past its expiry reads "expired".
 *  - Resend and revoke apply to open or expired invitations that were never
 *    closed. A row closed after its expiry (superseded by a newer invitation)
 *    also reads "expired" but has `revoked_at` set: it cannot be resent or
 *    revoked (409), so no action is offered for it.
 *  - Resend issues a NEW link and a fresh expiry on the same id; the previous
 *    link stops working. When delivery fails nothing changes (409).
 */
import { ApiError } from "../services/api.ts";
import type { Invitation, InvitationCreated, InvitationStatus } from "../services/organization.ts";
import type { PlatformInvitationQuery } from "../services/platform.ts";
import { adminErrorMessage, invitationBadge, type InvitationBadge } from "./organization.ts";
import { isOrgAdmin, isSuperAdmin } from "./roles.ts";

// ---------------------------------------------------------------- display

/** Subset of the Pill tones in components/admin/AdminUi.tsx. */
export type InvitationTone = "primary" | "success" | "danger" | "warning";

export interface InvitationStatusDisplay {
  label: InvitationBadge;
  tone: InvitationTone;
  /** Expired invitations get their own tone so they stand apart from pending ones. */
  expired: boolean;
}

const TONE: Readonly<Record<InvitationBadge, InvitationTone>> = {
  Pending: "primary",
  Accepted: "success",
  Revoked: "danger",
  Expired: "warning",
};

export function invitationStatusDisplay(status: string): InvitationStatusDisplay {
  const label = invitationBadge(status);
  return { label, tone: TONE[label], expired: label === "Expired" };
}

export type InvitationScope = "organization" | "platform";

type ActionFields = Pick<Invitation, "status" | "accepted_at" | "revoked_at">;

export interface InvitationActions {
  resend: boolean;
  revoke: boolean;
  /** Shown instead of the buttons when the invitation can no longer be resent. */
  resendBlockedReason?: string;
}

export const ACCEPTED_REASON = "Already accepted; the person has an account.";
export const REVOKED_REASON = "Revoked; send a new invitation instead.";
export const SUPERSEDED_REASON = "Closed (superseded by a newer invitation); send a new invitation instead.";

const mayManage = (currentRole: string | null | undefined, scope: InvitationScope): boolean =>
  scope === "organization" ? isOrgAdmin(currentRole) : isSuperAdmin(currentRole);

/**
 * Which actions to offer. Nothing at all unless the signed-in role manages
 * invitations in this scope (Organisation Admin for "organization", Super
 * Admin for "platform").
 */
export function invitationActions(inv: ActionFields, currentRole: string | null | undefined, scope: InvitationScope): InvitationActions {
  const none: InvitationActions = { resend: false, revoke: false };
  if (!mayManage(currentRole, scope)) return none;
  if (inv.status === "accepted" || inv.accepted_at) return { ...none, resendBlockedReason: ACCEPTED_REASON };
  if (inv.status === "revoked") return { ...none, resendBlockedReason: REVOKED_REASON };
  if (inv.revoked_at) return { ...none, resendBlockedReason: SUPERSEDED_REASON };
  if (inv.status === "open" || inv.status === "expired") return { resend: true, revoke: true };
  return none;
}

// ---------------------------------------------------------------- wording

export interface InvitationConfirmation {
  title: string;
  body: string;
  confirmLabel: string;
  tone: "danger" | "default";
}

type Recipient = Pick<Invitation, "email" | "status"> & { organization_name?: string };
const who = (inv: Recipient) => (inv.organization_name ? `${inv.email} (${inv.organization_name})` : inv.email);

export function resendConfirmation(inv: Recipient): InvitationConfirmation {
  const lead = inv.status === "expired" ? "This invitation has expired. " : "";
  return {
    title: "Resend invitation?",
    body: `${lead}A new invitation link with a fresh expiry will be sent to ${who(inv)}. The previous link stops working immediately.`,
    confirmLabel: "Resend",
    tone: "default",
  };
}

export function revokeConfirmation(inv: Recipient): InvitationConfirmation {
  return {
    title: "Revoke invitation?",
    body: `The invitation link sent to ${who(inv)} will stop working. To invite them later, send a new invitation.`,
    confirmLabel: "Revoke",
    tone: "danger",
  };
}

export interface ResultMessage {
  kind: "success" | "info";
  title: string;
  detail: string;
}

/** Toast after a successful resend: e-mailed, or a development link to pass on manually. */
export function resendSuccessMessage(created: Pick<InvitationCreated, "emailed" | "dev_invite_url"> & { invitation: Pick<Invitation, "email"> }): ResultMessage {
  if (created.emailed) {
    return { kind: "success", title: "Invitation resent", detail: `A new link was e-mailed to ${created.invitation.email}. The previous link no longer works.` };
  }
  if (created.dev_invite_url) {
    return { kind: "success", title: "Invitation resent", detail: "No e-mail was sent. Development only: copy the new link and send it manually. The previous link no longer works." };
  }
  return { kind: "info", title: "Invitation renewed", detail: "A new link was created but not e-mailed. The previous link no longer works." };
}

export const revokeSuccessMessage = (inv: Pick<Invitation, "email">): ResultMessage =>
  ({ kind: "success", title: "Invitation revoked", detail: inv.email });

export const TOO_MANY_RESENDS = "Too many resends; try again later.";
const NOT_COMPLETED = /not completed|could not be delivered|not configured/i;

/** Wording for errors from the resend and revoke endpoints (both scopes). */
export function invitationErrorMessage(error: unknown, action: "resend" | "revoke"): string {
  if (error instanceof ApiError) {
    if (error.status === 409) {
      const detail = error.detail ?? "";
      if (NOT_COMPLETED.test(detail)) {
        return `${detail}. No invitation was sent and the previous link still works.`.replace(/\.\./g, ".");
      }
      if (detail) return detail;
      return action === "resend"
        ? "This invitation can no longer be resent. Send a new invitation instead."
        : "This invitation is no longer open.";
    }
    if (error.status === 404) return "This invitation no longer exists or belongs to another organisation.";
    if (error.status === 429) return action === "resend" ? TOO_MANY_RESENDS : "Too many requests; try again later.";
    if (error.status === 403) return "Your role cannot manage these invitations.";
  }
  return adminErrorMessage(error, action === "resend" ? "The invitation was not resent." : "The invitation was not revoked.");
}

// ---------------------------------------------------------------- expiry

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

function span(ms: number): string {
  if (ms < MINUTE) return "less than a minute";
  if (ms < HOUR) { const m = Math.round(ms / MINUTE); return `${m} minute${m === 1 ? "" : "s"}`; }
  if (ms < DAY) { const h = Math.round(ms / HOUR); return `${h} hour${h === 1 ? "" : "s"}`; }
  const d = Math.round(ms / DAY);
  return `${d} day${d === 1 ? "" : "s"}`;
}

/**
 * "expires in 3 days" / "expired 2 hours ago" for pending and expired
 * invitations; null for accepted and revoked ones (the expiry no longer
 * matters) or an unreadable date.
 */
export function expiryText(inv: Pick<Invitation, "status" | "expires_at">, now: number = Date.now()): string | null {
  if (inv.status !== "open" && inv.status !== "expired") return null;
  const at = new Date(inv.expires_at).getTime();
  if (Number.isNaN(at)) return null;
  const diff = at - now;
  return diff > 0 ? `expires in ${span(diff)}` : `expired ${span(-diff)} ago`;
}

// ---------------------------------------------------------------- list helpers

/** Newest first. Does not mutate. */
export const sortInvitations = <I extends Pick<Invitation, "created_at">>(rows: readonly I[]): I[] =>
  [...rows].sort((a, b) => b.created_at.localeCompare(a.created_at));

/** Replace one row with the server's record, keeping fields it lacks (organisation name, invited by). */
export const mergeInvitation = <I extends Invitation>(rows: readonly I[], updated: Invitation): I[] =>
  rows.map((r) => (r.id === updated.id ? { ...r, ...updated } : r));

export interface InvitationFilters {
  organizationId: string;
  status: "" | InvitationStatus;
}

export const EMPTY_INVITATION_FILTERS: InvitationFilters = { organizationId: "", status: "" };

const STATUSES: readonly string[] = ["open", "accepted", "revoked", "expired"];
const SAFE_ID = /^[A-Za-z0-9-]{1,64}$/;

/** UI filters → GET /platform/invitations query; unknown values are dropped, never sent. */
export function buildPlatformInvitationQuery(filters: Partial<InvitationFilters>): PlatformInvitationQuery {
  const query: PlatformInvitationQuery = {};
  const org = filters.organizationId?.trim();
  if (org && SAFE_ID.test(org)) query.organization_id = org;
  if (filters.status && STATUSES.includes(filters.status)) query.status = filters.status;
  return query;
}

export const platformInvitationsKey = (query: PlatformInvitationQuery): string =>
  `platform-invitations:${query.organization_id ?? ""}:${query.status ?? ""}`;

export const STATUS_FILTER_OPTIONS: ReadonlyArray<{ value: InvitationStatus; label: InvitationBadge }> =
  (["open", "expired", "accepted", "revoked"] as const).map((value) => ({ value, label: invitationBadge(value) }));
