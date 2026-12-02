/**
 * Pure helpers for SBOM vulnerability analysis (Phase 2A, checkpoint 2A.4).
 *
 * Match classes are presented as the backend defines them; a PROBABLE match is
 * never described as a confirmed vulnerability, and no class implies that a
 * component is exploitable. Severities come only from scores a source
 * supplied; nothing is computed here.
 */
import { isUuid } from "./sbomInventory.ts";

export const MATCH_CLASSES = ["confirmed", "probable", "insufficient_information"] as const;
export type MatchClass = (typeof MATCH_CLASSES)[number];
export const SEVERITY_FILTERS = ["critical", "high", "medium", "low", "unscored"] as const;
export type SeverityFilter = (typeof SEVERITY_FILTERS)[number];
export const SOURCES = ["osv", "nvd"] as const;
export type VulnerabilitySource = (typeof SOURCES)[number];
export const VULN_SORTS = ["severity", "match", "components", "id"] as const;
export type VulnerabilitySort = (typeof VULN_SORTS)[number];

export const VULN_MAX_LIMIT = 200;
export const VULN_MAX_OFFSET = 100_000;
export const VULN_MAX_SEARCH_LENGTH = 200;
export const VULN_PAGE_SIZE = 50;

const VULN_ID = /^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9._:-]{1,80}$/;
/** What the hash router accepts as a path segment (utils/routes.ts SAFE_SEGMENT). */
const ROUTE_SEGMENT = /^[A-Za-z0-9._~-]{1,100}$/;

export const isVulnerabilityId = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 100 && VULN_ID.test(value);

/** Ids with characters the hash router does not carry (e.g. "RHSA-2024:1234") cannot have a detail link. */
export const isRoutableVulnerabilityId = (value: unknown): value is string => isVulnerabilityId(value) && ROUTE_SEGMENT.test(value);

// ---------------------------------------------------------------- URL filters

export interface VulnerabilityFilters {
  q: string;
  matchClass: MatchClass | "";
  ecosystem: string;
  severity: SeverityFilter | "";
  source: VulnerabilitySource | "";
  sort: VulnerabilitySort;
  offset: number;
}

export const DEFAULT_FILTERS: VulnerabilityFilters = { q: "", matchClass: "", ecosystem: "", severity: "", source: "", sort: "severity", offset: 0 };

const oneOf = <T extends string>(values: readonly T[], raw: string | null): T | "" =>
  raw !== null && (values as readonly string[]).includes(raw) ? (raw as T) : "";

/** Unknown or invalid values fall back to the defaults (never sent). `project_id` is returned separately. */
export function parseVulnerabilityQuery(query: string | null | undefined): { filters: VulnerabilityFilters; projectId: string | null } {
  const p = new URLSearchParams(query ?? "");
  const q = (p.get("q") ?? "").slice(0, VULN_MAX_SEARCH_LENGTH);
  const offset = Number(p.get("offset") ?? "0");
  const ecosystem = p.get("ecosystem") ?? "";
  const project = p.get("project_id");
  return {
    filters: {
      q: q.trim() ? q : "", matchClass: oneOf(MATCH_CLASSES, p.get("class")),
      ecosystem: ecosystem.length <= 100 && /^[A-Za-z0-9.:+_ -]*$/.test(ecosystem) ? ecosystem : "",
      severity: oneOf(SEVERITY_FILTERS, p.get("severity")), source: oneOf(SOURCES, p.get("source")),
      sort: oneOf(VULN_SORTS, p.get("sort")) || "severity",
      offset: Number.isInteger(offset) && offset >= 0 && offset <= VULN_MAX_OFFSET ? offset : 0,
    },
    projectId: project && isUuid(project) ? project : null,
  };
}

export function serialiseVulnerabilityQuery(f: VulnerabilityFilters, projectId?: string | null): string {
  const p = new URLSearchParams();
  if (projectId && isUuid(projectId)) p.set("project_id", projectId);
  if (f.q.trim()) p.set("q", f.q.trim());
  if (f.matchClass) p.set("class", f.matchClass);
  if (f.ecosystem) p.set("ecosystem", f.ecosystem);
  if (f.severity) p.set("severity", f.severity);
  if (f.source) p.set("source", f.source);
  if (f.sort !== "severity") p.set("sort", f.sort);
  if (f.offset > 0) p.set("offset", String(f.offset));
  return p.toString();
}

/** A change of anything but the page goes back to the first page. */
export function updateFilters(current: VulnerabilityFilters, change: Partial<VulnerabilityFilters>): VulnerabilityFilters {
  const next = { ...current, ...change };
  if (!("offset" in change)) next.offset = 0;
  return next;
}

// ---------------------------------------------------------------- presentation

export interface MatchClassView { label: string; short: string; description: string; tone: "danger" | "warning" | "neutral" }

export const MATCH_CLASS_VIEW: Record<MatchClass, MatchClassView> = {
  confirmed: {
    label: "Confirmed match", short: "Confirmed", tone: "danger",
    description: "The component's package and version fall inside a range the source declares affected.",
  },
  probable: {
    label: "Probable match — needs review", short: "Probable", tone: "warning",
    description: "The package was identified, but applicability or the version could not be fully evaluated. Not confirmed.",
  },
  insufficient_information: {
    label: "Insufficient information", short: "Insufficient info", tone: "neutral",
    description: "The component or the source data cannot be evaluated reliably (for example a missing or conflicting version).",
  },
};

export const MATCH_CLASS_ORDER: Record<MatchClass, number> = { confirmed: 0, probable: 1, insufficient_information: 2 };

export type DisplaySeverity = "Critical" | "High" | "Medium" | "Low";

/** The finding-style severity for a source-supplied score band; "unscored" has none. */
export function displaySeverity(band: SeverityFilter): DisplaySeverity | null {
  return band === "unscored" ? null : ({ critical: "Critical", high: "High", medium: "Medium", low: "Low" } as const)[band];
}

export const scoreLabel = (score: number | null): string => (score === null ? "Not scored by source" : score.toFixed(1));

const REASON_LABELS: Record<string, string> = {
  no_package_identifier: "No package URL or CPE",
  invalid_purl: "Invalid package URL",
  invalid_cpe: "Invalid CPE",
  unsupported_ecosystem: "Ecosystem not supported",
  cpe_identity_unspecified: "CPE without vendor/product",
  missing_version: "No version",
  wildcard_version: "Wildcard version",
  version_conflict: "Package URL version differs from the component version",
  unparseable_version: "Version not understood for this ecosystem",
  version_in_range: "Version inside an affected range",
  version_in_explicit_list: "Version listed as affected",
  version_outside_ranges: "Version outside the affected ranges",
  list_only_ecosystem: "Explicit version list only (ecosystem without comparator)",
  unsupported_ecosystem_semantics: "Ecosystem version rules not supported",
  git_range_not_evaluated: "Commit (GIT) range not evaluated",
  unsupported_range_type: "Range type not supported",
  range_bound_unparseable: "Range bound not understood",
  versions_list_truncated: "Affected version list truncated",
  no_applicability_data: "Source states no affected versions",
  cpe_source_unverified: "CPE from the SBOM (unverified)",
  cpe_version_unspecified: "CPE without a concrete version",
  cpe_version_not_comparable: "Versions cannot be ordered reliably",
  cpe_attribute_unspecified: "CPE attribute unspecified",
  cpe_attribute_mismatch: "CPE attribute differs",
  cpe_wildcard_pattern_not_supported: "CPE wildcard pattern not evaluated",
  cpe_exact_version_match: "Exact CPE version listed",
  version_within_nvd_bounds: "Version within NVD bounds",
  version_outside_nvd_bounds: "Version outside NVD bounds",
  version_conflict_with_cpe: "CPE version differs from the component version",
  nvd_configuration_requires_additional_conditions: "NVD applicability needs further conditions",
  nvd_negated_configuration: "NVD configuration uses negation",
  nvd_match_criteria_unsupported: "NVD criteria not supported",
};

/** A readable label for a backend reason code; unknown codes are shown as the code itself. */
export const reasonLabel = (code: string): string => REASON_LABELS[code] ?? code;

export function freshnessMessages(f: { stale: boolean; newer_intelligence: boolean; abandoned: boolean } | null | undefined): string[] {
  if (!f) return [];
  const out = [];
  if (f.stale) out.push("The SBOM documents changed after this analysis. Run a new analysis to include them.");
  if (f.newer_intelligence) out.push("Vulnerability intelligence was imported after this analysis. Run a new analysis to use it.");
  if (f.abandoned) out.push("The previous analysis did not finish and will be marked failed on the next request.");
  return out;
}

const ANALYSIS_ERRORS: Record<string, string> = {
  analysis_already_running: "An analysis for this project is already queued or running.",
  analysis_capacity_busy: "The analysis capacity is busy. Try again in a minute.",
  no_active_sbom_components: "This project has no imported SBOM components to analyse.",
  catalogue_empty: "No vulnerability intelligence has been imported yet. An operator must import OSV or NVD data first.",
  abandoned: "The analysis did not finish (the service restarted).",
  analysis_failed: "The analysis failed. Try again; if it keeps failing, contact an administrator.",
};

/** User-facing text for a fixed backend code or HTTP status; never the raw server message. */
export function analysisErrorMessage(codeOrStatus: string | number | null | undefined): string {
  if (typeof codeOrStatus === "string" && ANALYSIS_ERRORS[codeOrStatus]) return ANALYSIS_ERRORS[codeOrStatus];
  if (codeOrStatus === 429) return "Too many analysis requests. Wait a few minutes and try again.";
  if (codeOrStatus === 403) return "Your role in this project cannot start an analysis.";
  if (codeOrStatus === 404) return "This project is not available to you.";
  return ANALYSIS_ERRORS.analysis_failed;
}

/** Only http(s) links are rendered as links (the backend stores nothing else; this is a second line of defence). */
export const isSafeExternalUrl = (url: unknown): url is string => typeof url === "string" && /^https?:\/\/[^\s]+$/i.test(url);

/**
 * Whether the Run analysis action is offered: tenant admins and analysts. The
 * server decides (project write access); a viewer never sees the button.
 */
export const canRunAnalysis = (role: string | null | undefined): boolean => role === "admin" || role === "analyst";

/** Evidence entries as label/value text pairs; values are stringified, never rendered as HTML. */
export function evidenceEntries(evidence: Record<string, unknown> | null | undefined, max = 12): Array<[string, string]> {
  if (!evidence || typeof evidence !== "object") return [];
  return Object.entries(evidence).slice(0, max).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]);
}
