/**
 * Pure helpers for the SBOM Management screens (unit-tested under node --test).
 *
 * Nothing here decides validity: the backend detects the format from the
 * bytes and validates the document. The client only checks the file size
 * against the published limits so an obviously oversized file is not sent.
 */
import type {
  SbomComponent, SbomDependency, SbomDocumentSummary, SbomImportStatus, SbomResolutionStatus,
} from "../services/sbom.ts";

export const MIB = 1024 * 1024;
/** The backend's default upload cap (SBOM_UPLOAD_MAX_BYTES); a deployment may lower or raise it up to the absolute maximum. */
export const SBOM_DEFAULT_MAX_BYTES = 20 * MIB;
/** No deployment accepts more than this. */
export const SBOM_ABSOLUTE_MAX_BYTES = 50 * MIB;
/** The list endpoints return at most this many rows per request. */
export const SBOM_MAX_PAGE = 200;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < MIB) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / MIB).toFixed(1)} MiB`;
}

export interface FileCheck {
  ok: boolean;
  level: "error" | "warning" | null;
  message: string | null;
}

/** Size check only; the format is never judged by the name or the declared type. */
export function checkSelectedFile(file: { size: number }): FileCheck {
  if (file.size <= 0) return { ok: false, level: "error", message: "The file is empty." };
  if (file.size > SBOM_ABSOLUTE_MAX_BYTES) {
    return { ok: false, level: "error", message: `The file is ${formatBytes(file.size)}; SBOM uploads are limited to ${formatBytes(SBOM_ABSOLUTE_MAX_BYTES)}.` };
  }
  if (file.size > SBOM_DEFAULT_MAX_BYTES) {
    return { ok: true, level: "warning",
             message: `The file is ${formatBytes(file.size)}, above the default ${formatBytes(SBOM_DEFAULT_MAX_BYTES)} limit. The server will refuse it unless its limit was raised.` };
  }
  return { ok: true, level: null, message: null };
}

const FORMATS: Record<string, string> = { cyclonedx: "CycloneDX", spdx: "SPDX" };
const SERIALIZATIONS: Record<string, string> = { json: "JSON", xml: "XML", tag_value: "Tag-Value", yaml: "YAML" };

export function formatLabel(format: string | null, serialization: string | null): string {
  if (!format) return "Not detected";
  const name = FORMATS[format] ?? format;
  return serialization ? `${name} ${SERIALIZATIONS[serialization] ?? serialization}` : name;
}

export const documentTitle = (doc: Pick<SbomDocumentSummary, "document_name" | "file_name">): string =>
  doc.document_name?.trim() || doc.file_name;

export type ImportTone = "success" | "warning" | "critical" | "info";

export function importStatusView(doc: Pick<SbomDocumentSummary, "import_status" | "validation_status">): { label: string; tone: ImportTone } {
  if (doc.import_status === "failed") {
    return { label: doc.validation_status === "not_validated" ? "Unsupported" : "Failed", tone: "critical" };
  }
  if (doc.import_status === "pending") return { label: "Pending", tone: "info" };
  return doc.validation_status === "valid_with_warnings" ? { label: "Imported with warnings", tone: "warning" } : { label: "Imported", tone: "success" };
}

export const RESOLUTION_LABELS: Record<SbomResolutionStatus, string> = {
  resolved: "Resolved",
  unresolved_target: "Target not in document",
  unresolved_source: "Source not in document",
  unresolved: "Neither end in document",
};

export const isUnresolved = (status: SbomResolutionStatus): boolean => status !== "resolved";

export const IMPORT_STATUS_FILTERS: ReadonlyArray<{ value: SbomImportStatus | ""; label: string }> = [
  { value: "", label: "All statuses" }, { value: "completed", label: "Imported" }, { value: "failed", label: "Failed" },
];

const normalise = (value: string) => value.trim().toLowerCase();
const has = (haystack: Array<string | null | undefined>, needle: string) => haystack.some((v) => v != null && v.toLowerCase().includes(needle));

export function documentMatches(doc: SbomDocumentSummary, query: string): boolean {
  const q = normalise(query);
  return !q || has([doc.document_name, doc.file_name, doc.document_sha256, doc.original_format, doc.specification_version], q);
}

export function componentMatches(c: SbomComponent, query: string): boolean {
  const q = normalise(query);
  return !q || has([c.name, c.version, c.group_name, c.purl, c.cpe, c.supplier, c.source_reference, ...c.licenses.map((l) => l.value)], q);
}

export function dependencyMatches(d: SbomDependency, query: string): boolean {
  const q = normalise(query);
  return !q || has([d.source_reference, d.target_reference, d.relationship_type], q);
}

export function licenseSummary(licenses: ReadonlyArray<{ value: string }>): string {
  const values = [...new Set(licenses.map((l) => l.value).filter((v) => v && v !== "NOASSERTION"))];
  return values.length ? values.join(", ") : "—";
}

/** "depends_on" -> "depends on". */
export const relationshipLabel = (type: string): string => type.replace(/_/g, " ");

// ---------------------------------------------------------------- overview

export interface OverviewInput {
  total: number;
  completed: number;
  failed: number;
  /** Most recent documents (newest first), at most SBOM_MAX_PAGE. */
  recent: SbomDocumentSummary[];
}

export interface Overview {
  total: number;
  completed: number;
  failed: number;
  /** Neither completed nor failed (the backend vocabulary also has "pending"). */
  other: number;
  /** Completed imports with validation warnings, counted over `sample` documents. */
  withWarnings: number;
  /** How many documents the warning count and format split are based on. */
  sample: number;
  /** True when `sample` covers every document of the project. */
  exact: boolean;
  statusSlices: Array<{ key: string; label: string; value: number }>;
  formats: Array<{ label: string; value: number }>;
  latest: SbomDocumentSummary[];
}

/** Totals come from the server's counts; per-document breakdowns only from documents actually returned. */
export function computeOverview({ total, completed, failed, recent }: OverviewInput): Overview {
  const withWarnings = recent.filter((d) => d.import_status === "completed" && d.validation_status === "valid_with_warnings").length;
  const formats = new Map<string, number>();
  for (const d of recent) {
    if (d.import_status !== "completed") continue;
    const label = formatLabel(d.original_format, d.serialization);
    formats.set(label, (formats.get(label) ?? 0) + 1);
  }
  const other = Math.max(0, total - completed - failed);
  const exact = recent.length >= total;
  // Exact counts only: the warnings split is shown only when every document was returned.
  const imported = exact
    ? [{ key: "valid", label: "Imported", value: completed - withWarnings }, { key: "warnings", label: "Imported with warnings", value: withWarnings }]
    : [{ key: "completed", label: "Imported", value: completed }];
  return {
    total, completed, failed, other, withWarnings, sample: recent.length, exact,
    statusSlices: [...imported, { key: "failed", label: "Failed", value: failed }, { key: "other", label: "Other", value: other }]
      .filter((s) => s.value > 0),
    formats: [...formats.entries()].map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value || a.label.localeCompare(b.label)),
    latest: recent.slice(0, 5),
  };
}

// ---------------------------------------------------------------- detail tabs

export const DETAIL_TABS = ["overview", "components", "dependencies", "validation", "provenance"] as const;
export type DetailTab = (typeof DETAIL_TABS)[number];

export const detailTab = (section: string | undefined): DetailTab =>
  (DETAIL_TABS as readonly string[]).includes(section ?? "") ? (section as DetailTab) : "overview";

export const shortHash = (sha: string): string => (sha.length > 16 ? `${sha.slice(0, 12)}…${sha.slice(-4)}` : sha);
