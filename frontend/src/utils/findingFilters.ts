/**
 * Findings filters ↔ hash query (2026-11-23).
 *
 * The Findings page keeps its filters in the hash query so dashboard widgets
 * and copied links can open a filtered list:
 *
 *   #/vulnerabilities?severity=critical&status=open&module=web&cwe_id=CWE-79
 *
 * Pure functions (no React, no window) so they run under `node --test`.
 * Every value read from the URL is validated against the same rules the
 * backend applies; anything unknown or malformed is dropped, never guessed
 * or sent to the server.
 */
import {
  FINDING_MODULES,
  SEVERITIES,
  STATUSES,
  type ApiFindingStatus,
  type ApiSeverity,
  type FindingListParams,
  type FindingModule,
  type SortField,
} from "../services/findings.ts";
import { FINDING_SCANNERS } from "./findings.ts";

export interface FindingFilters {
  severity: ApiSeverity | "";
  status: ApiFindingStatus | "";
  module: FindingModule | "";
  /** Normalised `CWE-<digits>` or "". */
  cwe_id: string;
  scanner: string;
  search: string;
  sort: SortField;
  order: "asc" | "desc";
}

export const DEFAULT_FINDING_FILTERS: FindingFilters = {
  severity: "", status: "", module: "", cwe_id: "", scanner: "", search: "", sort: "last_seen_at", order: "desc",
};

export const MAX_SEARCH_LENGTH = 100;
const SORT_FIELDS: readonly SortField[] = ["last_seen_at", "first_seen_at", "severity", "status", "title", "occurrence_count"];

/** Mirrors the backend's `^CWE-\d{1,6}$` on GET /findings. */
const CWE_PATTERN = /^CWE-\d{1,6}$/;

export type CweCheck = { ok: true; value: string } | { ok: false; message: string };

/**
 * Validate a typed CWE. Accepts `CWE-79`, `cwe-79`, ` CWE-79 ` and a bare
 * `79`, all normalised to `CWE-79`; empty means "no CWE filter".
 */
export function checkCwe(raw: string): CweCheck {
  const text = raw.trim();
  if (!text) return { ok: true, value: "" };
  const candidate = /^\d+$/.test(text) ? `CWE-${text}` : text.toUpperCase();
  if (!CWE_PATTERN.test(candidate)) return { ok: false, message: "Use the form CWE-79 (CWE- followed by up to 6 digits)." };
  // Drop leading zeros so CWE-079 and CWE-79 are the same filter.
  return { ok: true, value: `CWE-${Number(candidate.slice(4))}` };
}

const pick = <T extends string>(allowed: readonly T[], value: string | null): T | "" =>
  value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : "";

/** Filters from a raw hash query (`severity=high&…`, with or without a leading `?`). */
export function parseFindingFilters(query: string | null | undefined): FindingFilters {
  let params: URLSearchParams;
  try {
    params = new URLSearchParams((query ?? "").replace(/^\?/, ""));
  } catch {
    return { ...DEFAULT_FINDING_FILTERS };
  }
  const cwe = checkCwe(params.get("cwe_id") ?? "");
  const search = (params.get("search") ?? "").trim().slice(0, MAX_SEARCH_LENGTH);
  return {
    severity: pick(SEVERITIES, params.get("severity")),
    status: pick(STATUSES, params.get("status")),
    module: pick(FINDING_MODULES, params.get("module")),
    cwe_id: cwe.ok ? cwe.value : "",
    scanner: pick(FINDING_SCANNERS, params.get("scanner")),
    search,
    sort: pick(SORT_FIELDS, params.get("sort")) || DEFAULT_FINDING_FILTERS.sort,
    order: pick(["asc", "desc"] as const, params.get("order")) || DEFAULT_FINDING_FILTERS.order,
  };
}

const QUERY_KEYS = ["severity", "status", "module", "cwe_id", "scanner", "search", "sort", "order"] as const;

/** Stable query string with only the non-default filters ("" when nothing is filtered). */
export function serialiseFindingFilters(filters: FindingFilters): string {
  const params = new URLSearchParams();
  for (const key of QUERY_KEYS) {
    const value = filters[key];
    if (value && value !== DEFAULT_FINDING_FILTERS[key]) params.set(key, value);
  }
  return params.toString();
}

/** Deep link for dashboard widgets: `findingsHash({ severity: "critical", status: "open" })`. */
export function findingsHash(filters: Partial<FindingFilters>): string {
  const query = serialiseFindingFilters(parseFindingFilters(serialiseFindingFilters({ ...DEFAULT_FINDING_FILTERS, ...filters })));
  return query ? `#/vulnerabilities?${query}` : "#/vulnerabilities";
}

/** Anything narrowing the list (sort/order are not filters). */
export const hasActiveFilters = (f: FindingFilters): boolean =>
  Boolean(f.severity || f.status || f.module || f.cwe_id || f.scanner || f.search);

/** GET /findings parameters for one page of the filtered list. */
export function findingListParams(f: FindingFilters, limit: number, offset: number): FindingListParams {
  return {
    severity: f.severity ? [f.severity] : undefined,
    status: f.status ? [f.status] : undefined,
    module: f.module || undefined,
    cwe_id: f.cwe_id || undefined,
    scanner: f.scanner || undefined,
    search: f.search || undefined,
    sort: f.sort,
    order: f.order,
    limit,
    offset,
  };
}
