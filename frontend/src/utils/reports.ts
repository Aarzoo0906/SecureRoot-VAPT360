/**
 * Report options (Day 25): defaults, validation and the request body. Pure
 * logic so it runs under `node --test`; the backend re-validates everything.
 */
import type { ApiFindingStatus, ApiSeverity } from "../services/findings.ts";
import type { Classification, ReportModule, ReportRequestBody, SupplyChainPreview } from "../services/reports.ts";

export const ALL_SEVERITIES: readonly ApiSeverity[] = ["critical", "high", "medium", "low", "informational"];
export const ALL_STATUSES: readonly ApiFindingStatus[] = ["open", "confirmed", "in_progress", "resolved", "false_positive", "accepted_risk"];
export const MAX_REPORT_ASSETS = 200;
/** Assessment categories a report can be limited to (2026-11-23). */
export const ALL_MODULES: readonly ReportModule[] = ["web", "api", "mobile", "network", "sbom"];
export const MODULE_LABELS: Readonly<Record<ReportModule, string>> = {
  web: "Web application", api: "API", mobile: "Mobile application", network: "Network",
  sbom: "Software supply chain (SBOM, VEX, container images)",
};

export interface ReportOptions {
  severities: ApiSeverity[];
  statuses: ApiFindingStatus[];
  /** null = every asset in the project. */
  assetIds: string[] | null;
  detectedFrom: string;   // "" or YYYY-MM-DD
  detectedTo: string;
  includeEvidence: boolean;
  includeComments: boolean;
  includeStatusHistory: boolean;
  classification: Classification;
  /** Assessment categories; all four = no restriction. */
  modules: ReportModule[];
  /** Indicative framework and compliance mapping section. */
  includeFrameworkMapping: boolean;
  /** Catalogue keys to show; null = every framework. */
  frameworks: string[] | null;
}

export const FRAMEWORK_GROUP_LABELS = {
  taxonomy: "Security testing categories",
  methodology: "Testing methodologies",
  security: "Security control frameworks",
  compliance: "Compliance frameworks",
} as const;

export const defaultReportOptions = (): ReportOptions => ({
  severities: [...ALL_SEVERITIES],
  statuses: [...ALL_STATUSES],
  assetIds: null,
  detectedFrom: "",
  detectedTo: "",
  includeEvidence: true,
  includeComments: true,
  includeStatusHistory: true,
  classification: "Confidential",
  modules: [...ALL_MODULES],
  includeFrameworkMapping: true,
  frameworks: null,
});

export type ReportOptionErrors = Partial<Record<"severities" | "statuses" | "assets" | "dates" | "modules" | "frameworks", string>>;

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const isRealDate = (v: string) => ISO_DATE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`))
  && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v;

export function validateReportOptions(o: ReportOptions): ReportOptionErrors {
  const errors: ReportOptionErrors = {};
  if (o.severities.length === 0) errors.severities = "Select at least one severity.";
  else if (o.severities.some((s) => !ALL_SEVERITIES.includes(s))) errors.severities = "Unknown severity selected.";
  if (o.statuses.length === 0) errors.statuses = "Select at least one status.";
  else if (o.statuses.some((s) => !ALL_STATUSES.includes(s))) errors.statuses = "Unknown status selected.";
  if (o.assetIds !== null) {
    if (o.assetIds.length === 0) errors.assets = "Select at least one asset, or report on all assets.";
    else if (o.assetIds.length > MAX_REPORT_ASSETS) errors.assets = `Select at most ${MAX_REPORT_ASSETS} assets.`;
  }
  const modules = o.modules;
  if (modules.length === 0) errors.modules = "Select at least one assessment category.";
  else if (modules.some((m) => !ALL_MODULES.includes(m))) errors.modules = "Unknown assessment category selected.";
  if (o.includeFrameworkMapping && o.frameworks !== null && o.frameworks.length === 0) {
    errors.frameworks = "Select at least one framework, or leave the mapping out.";
  }
  const from = o.detectedFrom.trim();
  const to = o.detectedTo.trim();
  if ((from && !isRealDate(from)) || (to && !isRealDate(to))) errors.dates = "Use valid dates (YYYY-MM-DD).";
  else if (from && to && from > to) errors.dates = "The start date must be on or before the end date.";
  return errors;
}

export const hasErrors = (e: ReportOptionErrors) => Object.keys(e).length > 0;

/** Only non-default values are sent; the backend's defaults are "everything". */
export function buildReportRequest(o: ReportOptions): ReportRequestBody {
  const body: ReportRequestBody = {};
  if (o.severities.length !== ALL_SEVERITIES.length) body.severities = ALL_SEVERITIES.filter((s) => o.severities.includes(s));
  if (o.statuses.length !== ALL_STATUSES.length) body.statuses = ALL_STATUSES.filter((s) => o.statuses.includes(s));
  if (o.assetIds !== null) body.asset_ids = [...new Set(o.assetIds)];
  if (o.detectedFrom.trim()) body.detected_from = o.detectedFrom.trim();
  if (o.detectedTo.trim()) body.detected_to = o.detectedTo.trim();
  if (!o.includeEvidence) body.include_evidence = false;
  if (!o.includeComments) body.include_comments = false;
  if (!o.includeStatusHistory) body.include_status_history = false;
  if (o.classification !== "Confidential") body.classification = o.classification;
  const modules = o.modules;
  if (modules.length !== ALL_MODULES.length) body.modules = ALL_MODULES.filter((m) => modules.includes(m));
  if (!o.includeFrameworkMapping) body.include_framework_mapping = false;
  else if (o.frameworks !== null) body.frameworks = [...new Set(o.frameworks)];
  return body;
}

export const toggle = <T,>(list: readonly T[], value: T): T[] =>
  list.includes(value) ? list.filter((v) => v !== value) : [...list, value];

const UNSAFE = /[^A-Za-z0-9._-]+/g;

/** The name the browser saves under: the server's (already safe) name if it
 * looks right, otherwise a locally built one. Never a path. */
export function safeDownloadName(serverName: string | null, projectName: string, today: Date = new Date()): string {
  // The server never sends a path; one with a separator is not trusted at all.
  if (serverName && !/[\\/]/.test(serverName)
      && /^[A-Za-z0-9][A-Za-z0-9._-]{0,150}\.pdf$/.test(serverName) && !serverName.includes("..")) {
    return serverName;
  }
  const slug = projectName.replace(UNSAFE, "-").replace(/-+/g, "-").replace(/^[-.]+|[-.]+$/g, "").slice(0, 40) || "project";
  const ymd = `${today.getFullYear()}${String(today.getMonth() + 1).padStart(2, "0")}${String(today.getDate()).padStart(2, "0")}`;
  return `AutoInspect-Report-${slug}-${ymd}.pdf`;
}

/** One-line summary of what the options include, for the confirmation step. */
export function describeOptions(o: ReportOptions, assetCount: number): string[] {
  const lines = [
    o.severities.length === ALL_SEVERITIES.length ? "All severities" : `Severities: ${o.severities.join(", ")}`,
    o.statuses.length === ALL_STATUSES.length ? "All statuses" : `Statuses: ${o.statuses.join(", ").replace(/_/g, " ")}`,
    o.assetIds === null ? `All ${assetCount} project asset(s)` : `${o.assetIds.length} of ${assetCount} asset(s)`,
    o.detectedFrom || o.detectedTo ? `Detected between ${o.detectedFrom || "the beginning"} and ${o.detectedTo || "today"}` : "Entire history",
    `Evidence ${o.includeEvidence ? "included" : "excluded"} · comments ${o.includeComments ? "included" : "excluded"} · history ${o.includeStatusHistory ? "included" : "excluded"}`,
    `Classification: ${o.classification}`,
    o.modules.length === ALL_MODULES.length
      ? "All assessment categories"
      : `Categories: ${ALL_MODULES.filter((m) => o.modules.includes(m)).map((m) => MODULE_LABELS[m]).join(", ")}`,
    !o.includeFrameworkMapping ? "Framework and compliance mapping excluded"
      : o.frameworks === null ? "Framework and compliance mapping: all frameworks (indicative)"
        : `Framework and compliance mapping: ${o.frameworks.length} selected (indicative)`,
  ];
  return lines;
}

/**
 * Preview rows for the software supply chain intelligence the report includes beside formal findings
 * (2026-12-10). The combined figure is a record count (SBOM + container), never a unique-vulnerability count.
 */
export function supplyChainPreviewRows(data: SupplyChainPreview): [string, number][] {
  return [
    ["SBOM documents", data.sbom_documents],
    ["Container images", data.container_images],
    ["Components", data.components],
    ["SBOM vulnerability matches", data.sbom_vulnerability_matches],
    ["Container vulnerability matches", data.container_vulnerability_matches],
    ["Combined records (not unique)", data.combined_records],
  ];
}
