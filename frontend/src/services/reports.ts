/**
 * Project PDF reports (Day 25). The backend builds the report from its own
 * records; the browser only sends validated options and saves the bytes it
 * gets back. Shapes mirror backend/app/schemas/report.py.
 */
import { request, requestBinary } from "./api.ts";
import type { ApiFindingStatus, ApiSeverity } from "./findings.ts";

export type Classification = "Confidential" | "Restricted" | "Internal";
/** Assessment categories (backend ScanModule, active ones only). "sbom" (2026-12-10) = SBOM and container image
 *  vulnerabilities promoted to Finding Management. */
export type ReportModule = "web" | "api" | "mobile" | "network" | "sbom";
export const CLASSIFICATIONS: readonly Classification[] = ["Confidential", "Restricted", "Internal"];

export interface ReportRequestBody {
  severities?: ApiSeverity[];
  statuses?: ApiFindingStatus[];
  asset_ids?: string[];
  detected_from?: string;
  detected_to?: string;
  include_evidence?: boolean;
  include_comments?: boolean;
  include_status_history?: boolean;
  classification?: Classification;
  /** Only findings from these assessment categories (2026-11-23). */
  modules?: ReportModule[];
  /** Indicative framework and compliance mapping section (2026-12-12); the server default is true. */
  include_framework_mapping?: boolean;
  /** Restrict the mapping to these catalogue keys; omitted = every framework. */
  frameworks?: string[];
}

/** One framework the mapping can show (backend FrameworkCatalogueEntry). */
export interface FrameworkCatalogueEntry {
  key: string;
  name: string;
  group: "taxonomy" | "methodology" | "security" | "compliance";
}

export const listReportFrameworks = (signal?: AbortSignal) =>
  request<FrameworkCatalogueEntry[]>("/api/v1/reports/framework-catalogue", { signal });

export interface ReportScopePreview {
  project_id: string;
  project_name: string;
  client_name: string;
  finding_count: number;
  max_findings: number;
  too_large: boolean;
  by_severity: Record<ApiSeverity, number>;
  by_status: Record<ApiFindingStatus, number>;
  assets_in_project: number;
  assets_selected: number;
  assets_in_authorized_scope: number;
  assets_assessed: number;
  completed_scan_jobs: number;
  scan_period_start: string | null;
  scan_period_end: string | null;
  /** Phase 3: findings matching every other option but outside the selected categories (older servers omit it). */
  excluded_by_category?: number;
  /** Informational supply chain totals; null when that category is not selected (older servers omit it). */
  supply_chain?: SupplyChainPreview | null;
}

/** Vulnerability intelligence the report includes independently of formal findings (2026-12-10). */
export interface SupplyChainPreview {
  sbom_documents: number;
  container_images: number;
  components: number;
  sbom_vulnerability_matches: number;
  container_vulnerability_matches: number;
  /** Sum of the two record counts: a record count, not a count of unique vulnerabilities. */
  combined_records: number;
  analysis_available: boolean;
  severity_filter_applies: boolean;
}

export interface GeneratedReport {
  blob: Blob;
  filename: string | null;
  reportId: string | null;
}

const path = (projectId: string, leaf: "preview" | "pdf") =>
  `/api/v1/projects/${encodeURIComponent(projectId)}/reports/${leaf}`;

export const previewReport = (projectId: string, body: ReportRequestBody, signal?: AbortSignal) =>
  request<ReportScopePreview>(path(projectId, "preview"), { method: "POST", body, signal, timeoutMs: 20_000 });

export async function generateReportPdf(projectId: string, body: ReportRequestBody, signal?: AbortSignal): Promise<GeneratedReport> {
  const res = await requestBinary(path(projectId, "pdf"), { method: "POST", body, signal, timeoutMs: 180_000 });
  return { blob: res.blob, filename: filenameFromDisposition(res.disposition), reportId: res.headers.get("X-Report-Id") };
}

/** `attachment; filename="X.pdf"` -> "X.pdf"; anything unexpected -> null. */
export function filenameFromDisposition(header: string | null): string | null {
  if (!header) return null;
  const match = /filename="([^"]+)"/i.exec(header) ?? /filename=([^;\s]+)/i.exec(header);
  return match ? match[1] : null;
}

// ---------------------------------------------------------------- stored reports (2026-11-23)

/** A generated report kept by the server (backend ReportRecord). */
export interface ReportRecord {
  id: string;
  reference: string;
  project_id: string;
  report_type: string;
  status: "completed" | "expired" | string;
  title: string;
  filename: string;
  generated_by_id: string | null;
  generated_at: string;
  finding_count: number;
  size_bytes: number;
  sha256: string;
  expires_at: string | null;
  parameters: Record<string, unknown>;
}

export interface OrganizationReportParams {
  project_id?: string;
  /** ISO datetimes (inclusive bounds). */
  generated_from?: string;
  generated_to?: string;
  limit?: number;
  offset?: number;
}

/** GET /projects/{id}/reports: viewers of the project may list too. */
export const listProjectReports = (projectId: string, params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
  request<ReportRecord[]>(`/api/v1/projects/${encodeURIComponent(projectId)}/reports`, { query: { ...params }, signal });

/** GET /organization/reports (Organisation Admin): every project in the organisation. */
export const listOrganizationReports = (params: OrganizationReportParams = {}, signal?: AbortSignal) =>
  request<ReportRecord[]>("/api/v1/organization/reports", { query: { ...params }, signal });

export const getReport = (reportId: string, signal?: AbortSignal) =>
  request<ReportRecord>(`/api/v1/reports/${encodeURIComponent(reportId)}`, { signal });

/** GET /reports/{id}/download → PDF bytes; ApiError 410 when retention expired it. */
export async function downloadStoredReport(reportId: string, signal?: AbortSignal): Promise<GeneratedReport> {
  const res = await requestBinary(`/api/v1/reports/${encodeURIComponent(reportId)}/download`, { method: "GET", signal, timeoutMs: 120_000 });
  return { blob: res.blob, filename: filenameFromDisposition(res.disposition), reportId: res.headers.get("X-Report-Id") };
}
