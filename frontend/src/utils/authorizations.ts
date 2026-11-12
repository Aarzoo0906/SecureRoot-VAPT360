/**
 * Pure helpers for authorization management (no React/DOM): status labels,
 * local-datetime ⇄ ISO conversion, validity-window validation, request
 * bodies, PATCH diff and error mapping. Mirrors backend/app/schemas/authorization.py.
 *
 * Datetime strategy
 * -----------------
 * `<input type="datetime-local">` yields "YYYY-MM-DDTHH:mm" with no zone.
 * The analyst means *their* local wall-clock time, so we build the instant
 * with the local-time Date constructor and serialise it as UTC ISO with a
 * trailing "Z" — a timezone-aware value the backend accepts, representing
 * exactly the intended local moment. For editing, the API's ISO instant is
 * converted back to local wall-clock components. `new Date(input).toISOString()`
 * is never used on a datetime-local string (browsers disagree on whether it
 * is local or UTC).
 */
import type { Authorization, AuthorizationCreate, AuthorizationUpdate, EffectiveStatus, ScopeApproval } from "../services/authorizations";

export const effectiveStatusLabel: Record<EffectiveStatus, "Draft" | "Pending" | "Active" | "Expired" | "Revoked"> = {
  draft: "Draft", pending: "Pending", active: "Active", expired: "Expired", revoked: "Revoked",
};

export const effectiveStatusHint: Record<EffectiveStatus, string> = {
  draft: "Recorded but not yet in force; set it to active once the document is signed.",
  pending: "Active, but the validity window has not started yet.",
  active: "In force now. Assets still need an approved scope revision to be assessable.",
  expired: "The validity window has ended; nothing under it can be assessed.",
  revoked: "Withdrawn. Irreversible through the API.",
};

const LOCAL = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/;
const pad = (n: number) => String(n).padStart(2, "0");

/** Parse a datetime-local value as the user's local wall-clock time. Null when malformed/impossible. */
export function parseLocalDateTime(value: string): Date | null {
  const m = LOCAL.exec(value.trim());
  if (!m) return null;
  const [y, mo, d, h, mi, s] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)];
  const date = new Date(y, mo - 1, d, h, mi, s, 0);
  const ok = date.getFullYear() === y && date.getMonth() === mo - 1 && date.getDate() === d && date.getHours() === h && date.getMinutes() === mi;
  return ok ? date : null;
}

/** datetime-local → timezone-aware ISO (UTC, "Z"). Null when invalid. */
export function localDateTimeToIso(value: string): string | null {
  const date = parseLocalDateTime(value);
  return date ? date.toISOString() : null;
}

/** API ISO instant → datetime-local value in the user's zone ("YYYY-MM-DDTHH:mm"). "" when invalid. */
export function isoToLocalDateTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** The zone the conversion assumes, for display next to the inputs. */
export const localTimeZoneName = (): string => {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "local time"; } catch { return "local time"; }
};

export const formatDateTime = (iso: string | null | undefined): string => {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(undefined, { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
};

// ---------------------------------------------------------------- form model
export interface AuthorizationFormValues {
  reference: string;
  authorized_party: string;
  authorized_by_name: string;
  valid_from: string;   // datetime-local
  valid_until: string;  // datetime-local
  document_reference: string;
  status: "draft" | "active";
}
export type AuthorizationFormErrors = Partial<Record<keyof AuthorizationFormValues, string>>;

export const EMPTY_AUTHORIZATION_FORM: AuthorizationFormValues = {
  reference: "", authorized_party: "", authorized_by_name: "", valid_from: "", valid_until: "", document_reference: "", status: "draft",
};
export const AUTHORIZATION_LIMITS = { reference: 100, authorized_party: 200, authorized_by_name: 150, document_reference: 500, reason: 2000 } as const;

export const formFromAuthorization = (a: Authorization): AuthorizationFormValues => ({
  reference: a.reference,
  authorized_party: a.authorized_party,
  authorized_by_name: a.authorized_by_name,
  valid_from: isoToLocalDateTime(a.valid_from),
  valid_until: isoToLocalDateTime(a.valid_until),
  document_reference: a.document_reference ?? "",
  // A revoked authorization cannot be edited at all; the form never sees it.
  status: a.status === "revoked" ? "active" : a.status,
});

export function validateAuthorizationForm(values: AuthorizationFormValues): AuthorizationFormErrors {
  const errors: AuthorizationFormErrors = {};
  const req = (key: "reference" | "authorized_party" | "authorized_by_name", label: string) => {
    const v = values[key].trim();
    if (!v) errors[key] = `${label} is required.`;
    else if (v.length > AUTHORIZATION_LIMITS[key]) errors[key] = `${label} must be at most ${AUTHORIZATION_LIMITS[key]} characters.`;
  };
  req("reference", "Reference");
  req("authorized_party", "Authorized party");
  req("authorized_by_name", "Authorized by");
  if (values.document_reference.length > AUTHORIZATION_LIMITS.document_reference) errors.document_reference = `Document reference must be at most ${AUTHORIZATION_LIMITS.document_reference} characters.`;
  const from = values.valid_from.trim() ? parseLocalDateTime(values.valid_from) : null;
  const until = values.valid_until.trim() ? parseLocalDateTime(values.valid_until) : null;
  if (!values.valid_from.trim()) errors.valid_from = "Validity start is required.";
  else if (!from) errors.valid_from = "Enter a valid start date and time.";
  if (!values.valid_until.trim()) errors.valid_until = "Validity end is required.";
  else if (!until) errors.valid_until = "Enter a valid end date and time.";
  if (from && until && until.getTime() < from.getTime()) errors.valid_until = "Validity end must be on or after the validity start.";
  return errors;
}

export function toAuthorizationCreateBody(values: AuthorizationFormValues): AuthorizationCreate {
  const body: AuthorizationCreate = {
    reference: values.reference.trim(),
    authorized_party: values.authorized_party.trim(),
    authorized_by_name: values.authorized_by_name.trim(),
    valid_from: localDateTimeToIso(values.valid_from) ?? "",
    valid_until: localDateTimeToIso(values.valid_until) ?? "",
    status: values.status,
  };
  const doc = values.document_reference.trim();
  if (doc) body.document_reference = doc;
  return body;
}

/** PATCH diff. Datetimes compare as instants, so re-saving an unchanged time sends nothing. */
export function toAuthorizationUpdateBody(original: Authorization, values: AuthorizationFormValues): AuthorizationUpdate {
  const body: AuthorizationUpdate = {};
  for (const key of ["reference", "authorized_party", "authorized_by_name"] as const) {
    const v = values[key].trim();
    if (v !== original[key]) body[key] = v;
  }
  const doc = values.document_reference.trim() || null;
  if (doc !== (original.document_reference ?? null)) body.document_reference = doc;
  for (const key of ["valid_from", "valid_until"] as const) {
    const iso = localDateTimeToIso(values[key]);
    if (iso && new Date(iso).getTime() !== new Date(original[key]).getTime()) body[key] = iso;
  }
  if (original.status !== "revoked" && values.status !== original.status) body.status = values.status;
  return body;
}

// ---------------------------------------------------------------- presentation helpers
export const canEdit = (a: Authorization): boolean => a.status !== "revoked";
/** Approval is possible only when the backend would accept it; the server still decides. */
export const approveBlockers = (a: Authorization, entryCount: number): string[] => {
  const blockers: string[] = [];
  if (a.status === "revoked") blockers.push("The authorization is revoked.");
  else if (a.status !== "active") blockers.push("The authorization is a draft; set it to active first.");
  if (a.effective_status === "expired") blockers.push("The validity window has ended.");
  if (entryCount === 0) blockers.push("The scope has no entries.");
  if (a.current_approval_id) blockers.push(`Revision v${a.current_approval_version} is current and the scope has not changed since.`);
  return blockers;
};

export const invalidationLabel: Record<string, string> = {
  scope_entry_added: "a scope entry was added",
  scope_entry_removed: "a scope entry was removed",
  authorization_updated: "the authorization was edited",
  authorization_revoked: "the authorization was revoked",
};

/** Compare an approval's entries with the live scope: what the next revision would change. */
export function snapshotDiff(approval: ScopeApproval | null, live: { asset_id: string; decision: string }[]) {
  const before = new Map((approval?.entries_snapshot ?? []).map((e) => [e.asset_id, e.decision]));
  const after = new Map(live.map((e) => [e.asset_id, e.decision]));
  const added = [...after.keys()].filter((id) => !before.has(id));
  const removed = [...before.keys()].filter((id) => !after.has(id));
  const changed = [...after.keys()].filter((id) => before.has(id) && before.get(id) !== after.get(id));
  return { added, removed, changed, unchanged: added.length + removed.length + changed.length === 0 };
}

export function authorizationErrorMessage(status: number | null, detail: string | null, action: "create" | "update" | "revoke" | "scope" | "approve"): string {
  switch (status) {
    case 400: return "The request was not valid. Check the form and try again.";
    case 401: return "Your session has expired. Please sign in again.";
    case 403: return "Only administrators can create, edit, revoke or approve authorizations and change scope.";
    case 404: return action === "create" ? "The project no longer exists." : "This authorization (or entry) no longer exists. The page will refresh.";
    case 409: {
      const d = detail ?? "";
      if (/reference already exists/i.test(d)) return "An authorization with this reference already exists in this project.";
      if (/already has a scope entry/i.test(d)) return "This asset already has a scope entry under this authorization. Remove it first to change the decision.";
      if (/revoked/i.test(d)) return "This authorization is revoked and can no longer be changed or approved.";
      if (/already approved/i.test(d)) return "The current scope is already approved; change the scope before approving again.";
      if (/no entries/i.test(d)) return "Add at least one scope entry before approving.";
      if (/expired/i.test(d)) return "This authorization has expired and cannot be approved.";
      if (/must be active/i.test(d)) return "Set the authorization to active before approving its scope.";
      if (/concurrent approval/i.test(d)) return "Another approval was recorded at the same time. Reload and review before approving again.";
      return detail ?? "The request conflicts with the current state.";
    }
    case 422: return detail ?? "Some fields are not valid.";
    case null: return "Could not reach the server. Check your connection and try again.";
    default: return status >= 500 ? "The server could not complete the request. Please try again later." : (detail ?? `Request failed (${status}).`);
  }
}
