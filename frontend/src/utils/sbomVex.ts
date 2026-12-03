/**
 * VEX (Phase 2B): pure helpers for the VEX screens, runnable under `node --test`.
 * Source of truth for codes and limits: backend/app/modules/sbom_vex (schemas.py,
 * parsing.py, correlation.py, reconciliation.py, service.py).
 *
 * - Every message shown for a server refusal is a fixed text chosen here by
 *   the refusal's code; server-provided text is never rendered as HTML.
 * - URL state (`#/sbom-vex?…`) is validated before any request; anything
 *   unknown falls back to the defaults (fail closed).
 * - Provenance is never "verified": no signature checking exists, and the UI
 *   says so wherever a document's author or publisher is shown.
 */
import { isIdentityKey, isUuid } from "./sbomInventory.ts";
import { isVulnerabilityId } from "./sbomVulnerabilities.ts";

export const VEX_STATUSES = ["affected", "not_affected", "fixed", "under_investigation"] as const;
export type VexStatus = (typeof VEX_STATUSES)[number];

export type VexTone = "danger" | "success" | "warning" | "neutral";

export const STATUS_VIEW: Record<VexStatus, { label: string; tone: VexTone; description: string }> = {
  affected: { label: "Affected", tone: "danger",
              description: "Stated as affected. This is not a statement of exploitability and does not create a finding." },
  not_affected: { label: "Not affected", tone: "success", description: "Stated as not affected; a justification or impact statement explains why." },
  fixed: { label: "Fixed", tone: "success", description: "Stated as fixed in this component version." },
  under_investigation: { label: "Under investigation", tone: "warning", description: "The publisher has not decided yet." },
};

export const isVexStatus = (value: unknown): value is VexStatus =>
  typeof value === "string" && (VEX_STATUSES as readonly string[]).includes(value);

/** OpenVEX's five justifications first, then the CycloneDX-only ones (backend models/sbom_vex.py JUSTIFICATIONS). */
export const JUSTIFICATIONS = [
  "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist",
  "requires_configuration", "requires_dependency", "requires_environment", "protected_by_compiler", "protected_at_runtime",
  "protected_at_perimeter", "protected_by_mitigating_control",
] as const;
export type Justification = (typeof JUSTIFICATIONS)[number];

export const JUSTIFICATION_LABELS: Record<Justification, string> = {
  component_not_present: "Component not present",
  vulnerable_code_not_present: "Vulnerable code not present",
  vulnerable_code_not_in_execute_path: "Vulnerable code not in execute path",
  vulnerable_code_cannot_be_controlled_by_adversary: "Vulnerable code cannot be controlled by an adversary",
  inline_mitigations_already_exist: "Inline mitigations already exist",
  requires_configuration: "Requires a configuration not in use",
  requires_dependency: "Requires a dependency not in use",
  requires_environment: "Requires an environment not in use",
  protected_by_compiler: "Protected by the compiler",
  protected_at_runtime: "Protected at runtime",
  protected_at_perimeter: "Protected at the perimeter",
  protected_by_mitigating_control: "Protected by a mitigating control",
};

export const isJustification = (value: unknown): value is Justification =>
  typeof value === "string" && (JUSTIFICATIONS as readonly string[]).includes(value);

export const justificationLabel = (value: string | null | undefined): string =>
  value ? (isJustification(value) ? JUSTIFICATION_LABELS[value] : value) : "—";

export const CORRELATION_STATUSES = ["resolved", "unresolved", "ambiguous", "not_in_project"] as const;
export type CorrelationStatus = (typeof CORRELATION_STATUSES)[number];

export const CORRELATION_VIEW: Record<CorrelationStatus, { label: string; tone: VexTone }> = {
  resolved: { label: "Matched to a component", tone: "success" },
  unresolved: { label: "Unresolved", tone: "warning" },
  ambiguous: { label: "Ambiguous: not applied", tone: "warning" },
  not_in_project: { label: "Not in this project", tone: "neutral" },
};

/** Correlation and review reason codes -> fixed explanations. Unknown codes are shown as the code itself. */
export const REASON_LABELS: Record<string, string> = {
  product_version_unspecified: "The product identifier has no version, so it cannot name one component version.",
  multiple_component_identities: "The identifier matches more than one component of this project; it is not applied.",
  component_not_in_project: "No component of this project has this exact identifier.",
  cpe_not_specific: "The CPE does not name a concrete vendor, product and version.",
  no_product_identifier: "The statement's product has no package URL or CPE; names are never matched.",
  bom_link_not_supported: "BOM-Link references to other documents are not resolved.",
  unresolved_reference: "The product reference does not point to a component in the VEX document.",
  version_ranges_not_supported: "Version ranges in VEX statements are not evaluated.",
  not_correlated: "Not yet correlated with this project's SBOM components.",
  statement_awaiting_review: "Imported VEX statements are advisory until an analyst accepts or rejects them.",
  conflicting_statements: "Publishers disagree about this component.",
  not_affected_without_justification: "Not affected is stated without a justification or impact statement.",
  decision_reopened: "The analyst decision was reopened.",
  new_intelligence_after_decision: "New VEX or vulnerability data arrived after the analyst decision.",
  accepted_statement_no_longer_applicable: "The statement the decision accepted no longer applies (withdrawn or superseded).",
};

export const reasonText = (code: string | null | undefined): string => (code ? REASON_LABELS[code] ?? code : "");

/** Trust policy (corrective task M1): only an analyst decision is ever effective; imported statements are advisory. */
export const EFFECTIVE_SOURCES = ["analyst", "none"] as const;
export type EffectiveSource = (typeof EFFECTIVE_SOURCES)[number];
export const EFFECTIVE_SOURCE_LABELS: Record<EffectiveSource, string> = {
  analyst: "Analyst decision", none: "Not decided",
};

/** Review state of a (vulnerability, component) pair (backend reconciliation.review_state). */
export const REVIEW_STATES = ["awaiting_review", "conflicting", "accepted", "rejected", "decided", "stale", "reopened", "no_statement"] as const;
export type ReviewState = (typeof REVIEW_STATES)[number];
export const REVIEW_STATE_VIEW: Record<ReviewState, { label: string; tone: VexTone; description: string }> = {
  awaiting_review: { label: "Awaiting analyst review", tone: "warning", description: "Imported statements are advisory until an analyst accepts or rejects them." },
  conflicting: { label: "Conflicting", tone: "warning", description: "Publishers disagree; an analyst must decide." },
  accepted: { label: "Accepted by analyst", tone: "success", description: "An analyst accepted a statement; its status is the effective status." },
  rejected: { label: "Rejected by analyst", tone: "neutral", description: "An analyst rejected a statement and recorded their own status." },
  decided: { label: "Analyst decision", tone: "success", description: "An analyst recorded a status without relying on a statement." },
  stale: { label: "Stale", tone: "danger", description: "New VEX or vulnerability data arrived, or the accepted statement no longer applies; decide again." },
  reopened: { label: "Reopened for review", tone: "warning", description: "The decision was reopened and is not effective." },
  no_statement: { label: "No VEX statement", tone: "neutral", description: "Only the automated match exists." },
};
export const isReviewState = (value: unknown): value is ReviewState =>
  typeof value === "string" && (REVIEW_STATES as readonly string[]).includes(value);

/** Per-statement review label: imported statements are unverified until an analyst accepts or rejects them. */
export const STATEMENT_REVIEW_LABELS: Record<"unreviewed" | "accepted" | "rejected", string> = {
  unreviewed: "Imported / unverified", accepted: "Accepted by analyst", rejected: "Rejected by analyst",
};

export const LIFECYCLE_LABELS: Record<string, string> = { active: "Active", superseded: "Superseded", withdrawn: "Withdrawn" };

export const PROVENANCE_NOTE =
  "Provenance unverified: VEX signatures are not checked. Author and publisher are as stated in the document.";

export const canWriteVex = (role: string | null | undefined): boolean => role === "admin" || role === "analyst";

// ---------------------------------------------------------------- limits (backend schemas.py / parsing.py)

export const VEX_MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
export const VEX_PAGE_SIZE = 50;
export const VEX_MAX_LIMIT = 200;
export const VEX_MAX_OFFSET = 100_000;
export const VEX_MAX_SEARCH_LENGTH = 200;
export const VEX_MAX_TEXT = 4000;
export const VEX_MAX_EVIDENCE = 20;
export const VEX_MAX_EVIDENCE_LENGTH = 500;
export const VEX_MAX_REASON = 500;

// ---------------------------------------------------------------- URL state

export const VEX_TABS = ["overview", "documents", "statements", "review"] as const;
export type VexTab = (typeof VEX_TABS)[number];

export interface VexFilters {
  tab: VexTab;
  q: string;
  status: VexStatus | "";
  source: EffectiveSource | "";
  review: "" | "required";
  reviewState: ReviewState | "";
  correlation: CorrelationStatus | "";
  document: string;
  offset: number;
}

export const DEFAULT_VEX_FILTERS: VexFilters = {
  tab: "overview", q: "", status: "", source: "", review: "", reviewState: "", correlation: "", document: "", offset: 0,
};

const pick = <T extends string>(value: string | null, allowed: readonly T[]): T | "" =>
  value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : "";

export function parseVexQuery(query: string): { filters: VexFilters; projectId: string | null } {
  const p = new URLSearchParams(query.startsWith("?") ? query.slice(1) : query);
  const q = (p.get("q") ?? "").trim();
  const offset = Number(p.get("offset") ?? "0");
  const document = p.get("document") ?? "";
  const projectId = p.get("project_id");
  return {
    projectId: projectId && isUuid(projectId) ? projectId : null,
    filters: {
      tab: pick(p.get("tab"), VEX_TABS) || "overview",
      q: q.length <= VEX_MAX_SEARCH_LENGTH ? q : "",
      status: pick(p.get("status"), VEX_STATUSES),
      source: pick(p.get("source"), EFFECTIVE_SOURCES),
      review: p.get("review") === "required" ? "required" : "",
      reviewState: pick(p.get("state"), REVIEW_STATES),
      correlation: pick(p.get("correlation"), CORRELATION_STATUSES),
      document: isUuid(document) ? document : "",
      offset: Number.isInteger(offset) && offset >= 0 && offset <= VEX_MAX_OFFSET ? offset : 0,
    },
  };
}

export function serialiseVexQuery(f: VexFilters, projectId: string | null): string {
  const p = new URLSearchParams();
  if (projectId) p.set("project_id", projectId);
  if (f.tab !== "overview") p.set("tab", f.tab);
  for (const key of ["q", "status", "source", "review", "correlation", "document"] as const) if (f[key]) p.set(key, f[key]);
  if (f.reviewState) p.set("state", f.reviewState);
  if (f.offset) p.set("offset", String(f.offset));
  return p.toString();
}

/** Changing anything but the page resets the offset; changing the tab also clears the tab-specific filters. */
export function updateVexFilters(current: VexFilters, change: Partial<VexFilters>): VexFilters {
  if (change.tab && change.tab !== current.tab) {
    return { ...DEFAULT_VEX_FILTERS, tab: change.tab, q: change.q ?? "", ...change, offset: change.offset ?? 0 };
  }
  const next = { ...current, ...change };
  if (!("offset" in change)) next.offset = 0;
  return next;
}

// ---------------------------------------------------------------- decision form

export interface DecisionForm {
  status: VexStatus | "";
  justification: Justification | "";
  comment: string;
  evidence: string;          // one reference per line
  remediation: string;
  statementId: string;
  verdict: "" | "accepted" | "rejected";
}

export const EMPTY_DECISION_FORM: DecisionForm = {
  status: "", justification: "", comment: "", evidence: "", remediation: "", statementId: "", verdict: "",
};

export const evidenceLines = (text: string): string[] => text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);

/** Field errors mirroring the backend's validation; an empty object means the form may be sent. */
export function validateDecision(form: DecisionForm): Partial<Record<keyof DecisionForm, string>> {
  const errors: Partial<Record<keyof DecisionForm, string>> = {};
  if (!isVexStatus(form.status)) errors.status = "Choose a status.";
  if (form.justification && !isJustification(form.justification)) errors.justification = "Choose a listed justification.";
  if (form.status === "not_affected" && !form.justification && !form.comment.trim()) {
    errors.justification = "Not affected needs a justification or a comment explaining why.";
  }
  if (form.comment.length > VEX_MAX_TEXT) errors.comment = `At most ${VEX_MAX_TEXT} characters.`;
  if (form.remediation.length > VEX_MAX_TEXT) errors.remediation = `At most ${VEX_MAX_TEXT} characters.`;
  const refs = evidenceLines(form.evidence);
  if (refs.length > VEX_MAX_EVIDENCE) errors.evidence = `At most ${VEX_MAX_EVIDENCE} references.`;
  else if (refs.some((r) => r.length > VEX_MAX_EVIDENCE_LENGTH)) errors.evidence = `Each reference is at most ${VEX_MAX_EVIDENCE_LENGTH} characters.`;
  else if (refs.some((r) => r.includes("://") && !/^https?:\/\//i.test(r))) errors.evidence = "Links must start with http:// or https://.";
  if (Boolean(form.statementId) !== Boolean(form.verdict)) errors.verdict = "Choose whether the statement is accepted or rejected.";
  if (form.statementId && !isUuid(form.statementId)) errors.verdict = "Invalid statement.";
  return errors;
}

export interface DecisionBody {
  status: VexStatus;
  justification: Justification | null;
  comment: string | null;
  evidence_refs: string[];
  remediation: string | null;
  statement_id: string | null;
  statement_verdict: "accepted" | "rejected" | null;
}

export function decisionBody(form: DecisionForm): DecisionBody {
  return {
    status: form.status as VexStatus,
    justification: form.justification || null,
    comment: form.comment.trim() || null,
    evidence_refs: evidenceLines(form.evidence),
    remediation: form.remediation.trim() || null,
    statement_id: form.statementId || null,
    statement_verdict: form.verdict || null,
  };
}

export const isDecisionTarget = (canonicalId: unknown, identityKey: unknown): boolean =>
  isVulnerabilityId(canonicalId) && isIdentityKey(identityKey);

// ---------------------------------------------------------------- refusals

const MESSAGES: Record<string, string> = {
  duplicate_document: "This exact VEX document is already imported (or being imported) in this project.",
  withdrawn_document: "This exact document was imported before and withdrawn. Re-import it explicitly to create a new, unreviewed document.",
  import_capacity_busy: "The import queue is full. Try again in a minute.",
  import_failed: "The import failed; nothing from the document was applied. Upload it again to retry.",
  abandoned: "The import did not finish (the service restarted). Upload the document again.",
  claim_failed: "The import could not be started. Upload the document again.",
  submission_failed: "The import could not be queued. Upload the document again.",
  document_version_exists: "A different document with the same identifier and version is already imported. Publish a new version instead.",
  document_not_withdrawable: "Only an imported document that is not already withdrawn can be withdrawn.",
  document_not_imported: "Only an imported document can be correlated.",
  inventory_too_large: "The project's SBOM inventory is larger than VEX correlation supports.",
  decision_exists: "A decision for this vulnerability and component already exists. Open it to change it.",
  decision_changed: "Someone else changed this decision meanwhile. Reload it and try again.",
  decision_already_open: "This decision is already reopened.",
  statement_not_applicable: "That statement does not apply to this vulnerability and component.",
  accepted_status_mismatch: "Accepting a statement adopts its status. To conclude differently, reject the statement and choose your own status.",
  component_not_found: "That component is not part of this project's SBOMs.",
  parser_busy: "The server is busy processing other uploads. Try again in about 30 seconds.",
  unsupported_format: "Only JSON CycloneDX VEX (1.4 to 1.6) and OpenVEX 0.2.0 documents are supported.",
  not_a_vex_document: "The file is not a CycloneDX VEX or OpenVEX document.",
};

/** A fixed message for a refusal code (or HTTP status); never the server's free text. */
export function vexErrorMessage(code: string | number | null | undefined): string {
  if (typeof code === "string" && MESSAGES[code]) return MESSAGES[code];
  switch (code) {
    case 401: return "Your session has expired. Sign in again.";
    case 403: return "Your role or project role does not allow this action.";
    case 404: return "Not found, or not visible to you.";
    case 413: return "The file is larger than the 5 MiB VEX upload limit.";
    case 415: return "Send the VEX file itself, not a form.";
    case 429: return "Too many requests in a short time. Wait a few minutes and try again.";
    case 503: return MESSAGES.parser_busy;
    default: return "The request failed. Try again.";
  }
}

export interface VexIssue { code: string; message: string; path: string | null }

export type VexUploadFailure =
  | { kind: "rejected"; message: string; documentId: string | null; errors: VexIssue[] }
  | { kind: "duplicate"; message: string; existingDocumentId: string | null }
  | { kind: "withdrawn"; message: string; existingDocumentId: string | null }
  | { kind: "other"; message: string };

export const VEX_PENDING_STATUSES = ["queued", "processing"] as const;
export const isPendingImport = (status: string | null | undefined): boolean =>
  status === "queued" || status === "processing";

/** The outcome of a finished asynchronous import, from the document itself (fixed messages, bounded issues). */
export function describeFailedImport(doc: { id: string; error_code?: string | null; validation_errors?: unknown }): VexUploadFailure {
  const code = doc.error_code ?? null;
  return { kind: "rejected", message: code && MESSAGES[code] ? MESSAGES[code] : "The document was rejected; nothing from it was applied.",
           documentId: isUuid(doc.id) ? doc.id : null, errors: issues(doc.validation_errors) };
}

const issues = (value: unknown): VexIssue[] =>
  Array.isArray(value)
    ? value.filter((i): i is VexIssue => !!i && typeof i === "object" && typeof (i as VexIssue).code === "string").slice(0, 50)
        .map((i) => ({ code: i.code, message: typeof i.message === "string" ? i.message : "", path: typeof i.path === "string" ? i.path : null }))
    : [];

/** Turn an upload refusal ({status, raw detail}) into a typed outcome with fixed messages. */
export function describeVexUploadError(error: { status: number | null; raw: unknown } | null | undefined): VexUploadFailure {
  if (!error) return { kind: "other", message: vexErrorMessage(null) };
  const raw = error.raw && typeof error.raw === "object" && !Array.isArray(error.raw) ? (error.raw as Record<string, unknown>) : {};
  const code = typeof raw.code === "string" ? raw.code : typeof error.raw === "string" ? error.raw : null;
  if (error.status === 422 && typeof raw.document_id === "string") {
    return { kind: "rejected", message: code && MESSAGES[code] ? MESSAGES[code] : "The document was rejected; nothing from it was applied.",
             documentId: isUuid(raw.document_id) ? raw.document_id : null, errors: issues(raw.errors) };
  }
  if (error.status === 409 && (code === "duplicate_document" || code === "withdrawn_document")) {
    const existing = typeof raw.existing_document_id === "string" && isUuid(raw.existing_document_id) ? raw.existing_document_id : null;
    return code === "duplicate_document"
      ? { kind: "duplicate", message: MESSAGES.duplicate_document, existingDocumentId: existing }
      : { kind: "withdrawn", message: MESSAGES.withdrawn_document, existingDocumentId: existing };
  }
  return { kind: "other", message: vexErrorMessage(code && MESSAGES[code] ? code : error.status) };
}

/** The refusal code carried by an API error's detail (`"code"` or `{code: …}`). */
export function refusalCode(raw: unknown): string | null {
  if (typeof raw === "string") return raw;
  if (raw && typeof raw === "object" && typeof (raw as { code?: unknown }).code === "string") return (raw as { code: string }).code;
  return null;
}

export const shortKey = (key: string): string => (key.length > 12 ? `${key.slice(0, 12)}…` : key);

export const vexWhen = (iso: string | null | undefined): string => (iso ? new Date(iso).toLocaleString() : "—");

export function componentLabel(c: { name?: string | null; version?: string | null; purl?: string | null; identity_key: string } | null | undefined,
                               fallbackKey?: string): string {
  if (!c) return fallbackKey ? shortKey(fallbackKey) : "Unknown component";
  if (c.name) return c.version ? `${c.name} ${c.version}` : c.name;
  return c.purl ?? shortKey(c.identity_key);
}
