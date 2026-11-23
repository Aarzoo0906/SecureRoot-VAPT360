/**
 * OpenAPI specifications — source of truth: app/api/routes/specifications.py,
 * schemas/api_specification.py, services/openapi_service.py (Day 23).
 *
 *   POST /api/v1/assets/{asset_id}/specifications/validate   analyst, admin → ValidationResult (nothing stored; 200 even when invalid)
 *        {content, format?: json|yaml, label?}                 422 {detail, errors[]} only for unparseable input / non-api asset
 *   POST /api/v1/assets/{asset_id}/specifications            analyst, admin → 201 Specification (metadata)
 *        {content, format?, label?, acknowledged: true}        409 identical to current · 422 invalid (structured) / not acknowledged
 *   GET  /api/v1/assets/{asset_id}/specifications?include_archived=   analyst, admin → Specification[] (newest first)
 *   GET  /api/v1/specifications/{id}                          analyst, admin → Specification
 *   GET  /api/v1/specifications/{id}/document                 analyst, admin → {id, version, content_sha256, redaction_count, document}
 *   GET  /api/v1/specifications/{id}/inventory?limit&offset   analyst, admin → {items, total, limit, offset}
 *   POST /api/v1/specifications/{id}/archive {reason}         admin → Specification (logical deletion)
 *
 * The document is sent as JSON text (no multipart, no filenames). The server
 * never fetches `spec_url`; the stored document is canonical and redacted.
 * An imported specification never changes assets, scope or scan targets.
 */
import { request } from "./api.ts";

export const MAX_SPEC_BYTES = 2 * 1024 * 1024;
export type SpecFormat = "json" | "yaml";

export interface SpecIssue { path: string; message: string }
export type ServerComparison = "match" | "mismatch" | "relative" | "unresolved" | "invalid";
export interface SpecServer { url: string; description: string | null; kind: "absolute" | "relative" | "template" | "invalid"; origin: string | null; comparison: ServerComparison }
export type SecurityState = "declared" | "none" | "inherited" | "undeclared";
export interface InventoryRow {
  path: string; method: string; operation_id: string | null; summary: string | null; tags: string[];
  parameters: Array<{ name?: string; in?: string; required?: boolean; ref?: string }>; parameter_count: number;
  request_body: boolean; responses: string[]; security: SecurityState; deprecated: boolean;
}
export interface ValidationSummary {
  status: string; error_count: number; warning_count: number; path_count: number; operation_count: number; server_count: number;
  redaction_count: number; inventory_truncated: boolean; servers_matching: number; servers_mismatching: number;
}
export interface ValidationResult {
  valid: boolean; status: "valid" | "valid_with_warnings" | "invalid"; spec_version: string; title: string | null; source_format: SpecFormat;
  errors: SpecIssue[]; warnings: SpecIssue[]; summary: ValidationSummary; servers: SpecServer[]; asset_target: string;
  inventory_preview: InventoryRow[]; operation_count: number; path_count: number; redaction_count: number;
  content_sha256: string; submitted_sha256: string; size_bytes: number;
}
export interface Specification {
  id: string; asset_id: string; project_id: string; version: number; source_format: SpecFormat; spec_version: string; title: string | null; label: string | null;
  content_sha256: string; submitted_sha256: string; size_bytes: number; validation_status: string; validation_summary: ValidationSummary; servers: SpecServer[];
  path_count: number; operation_count: number; redaction_count: number; created_by_id: string | null; created_at: string;
  superseded_at: string | null; archived_at: string | null; archived_by_id: string | null; archive_reason: string | null; is_current: boolean;
}
export interface SpecificationDocument { id: string; version: number; content_sha256: string; redaction_count: number; document: Record<string, unknown> }
export interface InventoryPage { items: InventoryRow[]; total: number; limit: number; offset: number }
export interface SpecValidateBody { content: string; format?: SpecFormat; label?: string }
export interface SpecImportBody extends SpecValidateBody { acknowledged: boolean }

const BASE = "/api/v1/specifications";
const assetPath = (assetId: string) => `/api/v1/assets/${encodeURIComponent(assetId)}/specifications`;

export const validateSpecification = (assetId: string, body: SpecValidateBody) => request<ValidationResult>(`${assetPath(assetId)}/validate`, { method: "POST", body, timeoutMs: 30_000 });
export const importSpecification = (assetId: string, body: SpecImportBody) => request<Specification>(assetPath(assetId), { method: "POST", body, timeoutMs: 30_000 });
export const listSpecifications = (assetId: string, includeArchived = false, signal?: AbortSignal) =>
  request<Specification[]>(assetPath(assetId), { query: includeArchived ? { include_archived: "true" } : {}, signal });
export const getSpecification = (id: string, signal?: AbortSignal) => request<Specification>(`${BASE}/${encodeURIComponent(id)}`, { signal });
export const getSpecificationDocument = (id: string, signal?: AbortSignal) => request<SpecificationDocument>(`${BASE}/${encodeURIComponent(id)}/document`, { signal });
export const getSpecificationInventory = (id: string, params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
  request<InventoryPage>(`${BASE}/${encodeURIComponent(id)}/inventory`, { query: { ...params }, signal });
export const archiveSpecification = (id: string, reason: string) => request<Specification>(`${BASE}/${encodeURIComponent(id)}/archive`, { method: "POST", body: { reason } });
