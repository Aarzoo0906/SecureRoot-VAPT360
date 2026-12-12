/**
 * Pure helpers for OpenAPI specification management (Day 23). The server is
 * the validator; these only pre-check size/format in the browser, label the
 * server's answers and map errors to messages.
 */
import type { ApiError } from "../services/api";
import type { InventoryRow, SecurityState, ServerComparison, SpecFormat, SpecIssue, ValidationResult } from "../services/specifications";

/** Mirrors the backend/service limit (2 MiB); kept local so this module has no runtime import. */
export const MAX_SPEC_BYTES = 2 * 1024 * 1024;

export const utf8Bytes = (text: string): number => new TextEncoder().encode(text).length;

/** Guess from the first non-blank character; the user can override and the server detects too. */
export const detectFormat = (text: string): SpecFormat => (/^[{[]/.test(text.trimStart()) ? "json" : "yaml");

/** Client-side pre-check (the backend enforces the real limit). */
export function clientPrecheck(text: string): string | null {
  if (!text.trim()) return "Paste or load a specification first.";
  const bytes = utf8Bytes(text);
  if (bytes > MAX_SPEC_BYTES) return `The document is ${(bytes / 1024 / 1024).toFixed(2)} MiB; the limit is ${MAX_SPEC_BYTES / 1024 / 1024} MiB.`;
  if (text.includes("\u0000")) return "The document contains NUL bytes.";
  return null;
}

/** File names are never sent; only the text is. Accept common spec extensions as a hint. */
export const ACCEPTED_FILE_TYPES = ".json,.yaml,.yml,application/json,application/yaml,text/yaml";

export const comparisonLabel: Record<ServerComparison, { label: string; tone: "ok" | "warn" | "dim" | "bad" }> = {
  match: { label: "Same origin as the asset", tone: "ok" },
  mismatch: { label: "Different origin — not covered by this asset", tone: "warn" },
  relative: { label: "Relative — resolves against the asset URL", tone: "dim" },
  unresolved: { label: "Template without defaults — cannot be compared", tone: "dim" },
  invalid: { label: "Not an http(s) URL", tone: "bad" },
};

export const securityLabel: Record<SecurityState, { label: string; tone: "ok" | "warn" | "dim" }> = {
  declared: { label: "Security declared", tone: "ok" },
  inherited: { label: "Inherits top-level security", tone: "ok" },
  none: { label: "Explicitly no security", tone: "warn" },
  undeclared: { label: "No security declared", tone: "warn" },
};

export interface SecurityObservations { noSchemes: boolean; undeclared: number; none: number; mismatchedServers: number; httpServers: number; redactions: number }

/** Counts shown in the review step; informational, derived only from the server's result. */
export function observations(result: ValidationResult, hasSecuritySchemes: boolean | null = null): SecurityObservations {
  return {
    noSchemes: hasSecuritySchemes === false,
    undeclared: result.inventory_preview.filter((r) => r.security === "undeclared").length,
    none: result.inventory_preview.filter((r) => r.security === "none").length,
    mismatchedServers: result.servers.filter((s) => s.comparison === "mismatch").length,
    httpServers: result.servers.filter((s) => s.origin?.startsWith("http://")).length,
    redactions: result.redaction_count,
  };
}

/** Group issues by top-level area for display. */
export function groupIssues(issues: SpecIssue[]): Array<{ area: string; items: SpecIssue[] }> {
  const groups = new Map<string, SpecIssue[]>();
  for (const i of issues) {
    const area = i.path === "" ? "document" : i.path.split("/")[1] || "document";
    groups.set(area, [...(groups.get(area) ?? []), i]);
  }
  return [...groups.entries()].map(([area, items]) => ({ area, items }));
}

/** Pretty JSON-pointer: "/paths/~1pets/get" → "paths › /pets › get". */
export const prettyPath = (pointer: string): string =>
  pointer ? pointer.split("/").slice(1).map((t) => t.replace(/~1/g, "/").replace(/~0/g, "~")).join(" › ") : "document";

export const methodTone: Record<string, string> = { GET: "text-success-fg", POST: "text-primary-fg", PUT: "text-warning-fg", PATCH: "text-warning-fg", DELETE: "text-critical-fg", HEAD: "text-text-dim", OPTIONS: "text-text-dim", TRACE: "text-text-dim" };

export const inventoryRowKey = (r: InventoryRow): string => `${r.method} ${r.path}`;

/** Fixed, honest wording for the Day 22 API page. */
export const NUCLEI_SPEC_NOTE: readonly string[] = [
  "The imported API specification is available for documentation and offline analysis (the OpenAPI checks profile).",
  "Nuclei evaluates the API asset's base URL only, with its fixed approved templates.",
  "Imported endpoints are not passed to Nuclei and do not change what it requests.",
  "The endpoint inventory does not expand the authorization scope; approval still comes from the Authorizations page.",
];

export function specErrorMessage(err: ApiError | null, action: "validate" | "import" | "archive" | "load"): string {
  const status = err?.status ?? null;
  switch (status) {
    case 401: return "Your session has expired. Please sign in again.";
    case 403: return action === "archive" ? "Only administrators can archive a specification." : "You do not have permission to manage specifications.";
    case 404: return "The asset or specification no longer exists.";
    case 409: return err?.detail ?? (action === "archive" ? "This specification is already archived." : "This document is already the current version.");
    case 413: return "The document is too large for the server.";
    case 422: return err?.detail ?? "The document was rejected by the server.";
    case null: return "Could not reach the server. Check your connection and try again.";
    default: return status >= 500 ? "The server could not complete the request. Please try again later." : (err?.detail ?? `Request failed (${status}).`);
  }
}
