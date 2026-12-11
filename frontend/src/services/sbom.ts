/**
 * SBOM Management API (optional module "sbom"). Source of truth:
 * backend/app/modules/sbom/routes.py and schemas.py. Every call goes through
 * the shared authenticated client (bearer token, renewal, 401 handling).
 *
 *   POST /api/v1/sbom/documents?project_id=&asset_id=&file_name=   raw SBOM body (not multipart) -> 201 detail
 *        409 duplicate {message, existing_document_id?}; 413 too large; 415 multipart; 422 failed import
 *        {message, document_id, import_status, validation_status, detected_format, specification_version, errors, warnings};
 *        429 rate limit; 503 import capacity busy
 *   GET  /api/v1/sbom/documents?project_id=&asset_id=&import_status=&include_archived=&limit=&offset=   page
 *   GET  /api/v1/sbom/documents/{id}                 detail (never the content)
 *   GET  /api/v1/sbom/documents/{id}/download        the original bytes
 *   GET  /api/v1/sbom/documents/{id}/components      page (source order)
 *   GET  /api/v1/sbom/documents/{id}/dependencies    page (?resolution_status=)
 *
 * Callers must only use these while module discovery reports "sbom" enabled
 * (the routes do not exist otherwise). No organisation id is ever sent: the
 * backend derives the tenant from the session.
 */
import { ApiError, request, requestBinary, requestUpload, type Page } from "./api.ts";
import { filenameFromDisposition } from "./reports.ts";

const BASE = "/api/v1/sbom/documents";

export type SbomImportStatus = "completed" | "failed" | "pending";
export type SbomValidationStatus = "valid" | "valid_with_warnings" | "invalid" | "not_validated";
export type SbomResolutionStatus = "resolved" | "unresolved_target" | "unresolved_source" | "unresolved";

export interface SbomIssue {
  code: string;
  message: string;
  path?: string | null;
}

export interface SbomDocumentSummary {
  id: string;
  project_id: string;
  asset_id: string | null;
  file_name: string;
  media_type: string | null;
  file_size: number;
  document_sha256: string;
  original_format: string | null;
  serialization: string | null;
  specification_version: string | null;
  document_name: string | null;
  import_status: SbomImportStatus;
  validation_status: SbomValidationStatus;
  component_count: number;
  dependency_count: number;
  imported_by_id: string | null;
  imported_at: string;
  archived_at: string | null;
}

export interface SbomDocumentDetail extends SbomDocumentSummary {
  document_serial_number: string | null;
  document_namespace: string | null;
  document_version: number | null;
  source_created_at: string | null;
  provenance: Record<string, unknown>;
  validation_errors: SbomIssue[];
  validation_warnings: SbomIssue[];
  created_at: string;
  updated_at: string;
}

export interface SbomLicense { kind: string; value: string; source?: string; url?: string }
export interface SbomChecksum { algorithm: string; value: string; original_algorithm?: string }
export interface SbomExternalReference { type: string; locator: string; category?: string; comment?: string }

export interface SbomComponent {
  id: string;
  sbom_document_id: string;
  ordinal: number;
  source_reference: string | null;
  identity_key: string;
  name: string;
  version: string | null;
  group_name: string | null;
  component_type: string | null;
  purl: string | null;
  cpe: string | null;
  supplier: string | null;
  publisher: string | null;
  description: string | null;
  licenses: SbomLicense[];
  checksums: SbomChecksum[];
  external_references: SbomExternalReference[];
  component_metadata: Record<string, unknown>;
}

export interface SbomDependency {
  id: string;
  sbom_document_id: string;
  source_component_id: string | null;
  target_component_id: string | null;
  source_reference: string;
  target_reference: string;
  relationship_type: string;
  resolution_status: SbomResolutionStatus;
  dependency_metadata: Record<string, unknown>;
}

export interface DocumentQuery {
  projectId: string;
  assetId?: string | null;
  importStatus?: SbomImportStatus | null;
  limit?: number;
  offset?: number;
}

export const listSbomDocuments = ({ projectId, assetId, importStatus, limit = 25, offset = 0 }: DocumentQuery, signal?: AbortSignal) =>
  request<Page<SbomDocumentSummary>>(BASE, {
    signal, query: { project_id: projectId, asset_id: assetId ?? undefined, import_status: importStatus ?? undefined, limit, offset },
  });

export const getSbomDocument = (id: string, signal?: AbortSignal) =>
  request<SbomDocumentDetail>(`${BASE}/${encodeURIComponent(id)}`, { signal });

export const listSbomComponents = (id: string, { limit = 50, offset = 0 }: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
  request<Page<SbomComponent>>(`${BASE}/${encodeURIComponent(id)}/components`, { signal, query: { limit, offset } });

export const listSbomDependencies = (
  id: string, { resolutionStatus, limit = 50, offset = 0 }: { resolutionStatus?: SbomResolutionStatus | null; limit?: number; offset?: number } = {},
  signal?: AbortSignal,
) => request<Page<SbomDependency>>(`${BASE}/${encodeURIComponent(id)}/dependencies`, {
  signal, query: { resolution_status: resolutionStatus ?? undefined, limit, offset },
});

/** Synchronous import on the server: parsing a ~20 MiB SBOM plus storage takes tens of seconds. */
export const SBOM_UPLOAD_TIMEOUT_MS = 10 * 60 * 1000;

export interface UploadParams {
  projectId: string;
  assetId?: string | null;
  file: Blob;
  fileName: string;
  signal?: AbortSignal;
}

/** The file itself is the request body (the backend has no multipart parser); the browser sets Content-Length. */
export function uploadSbomDocument({ projectId, assetId, file, fileName, signal }: UploadParams): Promise<SbomDocumentDetail> {
  const declared = file.type && !file.type.toLowerCase().startsWith("multipart/") ? file.type : "application/octet-stream";
  return requestUpload<SbomDocumentDetail>(BASE, {
    body: file, contentType: declared, signal, timeoutMs: SBOM_UPLOAD_TIMEOUT_MS,
    query: { project_id: projectId, asset_id: assetId ?? undefined, file_name: fileName },
  });
}

export async function downloadSbomDocument(id: string, fallbackName: string, signal?: AbortSignal): Promise<{ blob: Blob; filename: string }> {
  const res = await requestBinary(`${BASE}/${encodeURIComponent(id)}/download`, { method: "GET", signal, timeoutMs: 120_000 });
  return { blob: res.blob, filename: filenameFromDisposition(res.disposition) ?? fallbackName };
}

// ---------------------------------------------------------------- upload outcomes

export type UploadFailure =
  | { kind: "failed_import"; message: string; documentId: string | null; validationStatus: string | null;
      detectedFormat: string | null; specificationVersion: string | null; errors: SbomIssue[]; warnings: SbomIssue[] }
  | { kind: "duplicate"; message: string; existingDocumentId: string | null }
  | { kind: "too_large" | "unsupported_body" | "rate_limited" | "busy" | "forbidden" | "not_found" | "length_required" | "other"; message: string };

const issues = (value: unknown): SbomIssue[] =>
  Array.isArray(value)
    ? value.filter((i): i is SbomIssue => !!i && typeof i === "object" && typeof (i as SbomIssue).code === "string")
        .map((i) => ({ code: i.code, message: typeof i.message === "string" ? i.message : "", path: typeof i.path === "string" ? i.path : null }))
    : [];

const text = (value: unknown): string | null => (typeof value === "string" && value ? value : null);

/** Turn an upload error into a typed outcome, using the backend's own response body. */
export function describeUploadError(error: unknown): UploadFailure {
  if (!(error instanceof ApiError)) return { kind: "other", message: "The upload failed unexpectedly." };
  const raw = (error.raw && typeof error.raw === "object" && !Array.isArray(error.raw) ? error.raw : {}) as Record<string, unknown>;
  const message = text(raw.message) ?? error.message;
  switch (error.status) {
    case 422:
      if ("import_status" in raw) {
        return { kind: "failed_import", message, documentId: text(raw.document_id), validationStatus: text(raw.validation_status),
                 detectedFormat: text(raw.detected_format), specificationVersion: text(raw.specification_version),
                 errors: issues(raw.errors), warnings: issues(raw.warnings) };
      }
      return { kind: "other", message: error.message };
    case 409:
      return { kind: "duplicate", message, existingDocumentId: text(raw.existing_document_id) };
    case 413: return { kind: "too_large", message: error.message };
    case 415: return { kind: "unsupported_body", message: error.message };
    case 411: return { kind: "length_required", message: error.message };
    case 429: return { kind: "rate_limited", message: "Too many uploads in a short time. Wait a few minutes and try again." };
    case 503: return { kind: "busy", message: "The server is busy importing other SBOMs. Try again in about 30 seconds." };
    case 403: return { kind: "forbidden", message: "Your role or project role does not allow uploading SBOMs to this project." };
    case 404: return { kind: "not_found", message: error.message };
    default: return { kind: "other", message: error.message };
  }
}
