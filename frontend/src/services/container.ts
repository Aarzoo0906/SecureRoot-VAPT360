/**
 * Container image scanning API (Phase 3). Mounted by the backend only while the "container-scanning" module is
 * enabled (which requires "sbom" and "sbom-vulnerabilities").
 *
 *   GET    /api/v1/container/registries                       organisation registries
 *   POST   /api/v1/container/registries                       admin
 *   PATCH  /api/v1/container/registries/{id}                  admin
 *   DELETE /api/v1/container/registries/{id}                  admin
 *   GET    /api/v1/container/images?project_id=
 *   GET    /api/v1/container/images/{asset_id}?project_id=
 *   POST   /api/v1/container/scan-results/{result_id}/import?project_id=&analyse=   analyst/admin
 *   GET    /api/v1/container/images/{asset_id}/vulnerabilities/export?project_id=&format=csv|json
 *   GET    /api/v1/container/images/{asset_id}/report?project_id=        image security report (PDF), analyst/admin
 *
 * A scan itself is an ordinary scan job: POST /api/v1/projects/{id}/scan-jobs with the container profile.
 * Registry credentials never pass through this API: a registry names only an operator secret (credential_ref).
 */
import { request, requestBinary } from "./api.ts";
import { isUuid } from "../utils/sbomInventory.ts";
import { CREDENTIAL_REF, normaliseRegistryHost } from "../utils/container.ts";

const BASE = "/api/v1/container";

export type RegistryAuthMode = "anonymous" | "secret_ref";
export type RegistryStatus = "ok" | "not_registered" | "disabled" | "not_allowed_by_operator" | "invalid_reference";
export type ImportStatus = "pending" | "imported" | "failed";

export interface ContainerRegistry {
  id: string;
  name: string;
  host: string;
  auth_mode: RegistryAuthMode;
  credential_ref: string | null;
  is_enabled: boolean;
  operator_allowed: boolean;
  created_at: string;
  updated_at: string;
}

/** 2026-12-10: a container scan job against one registry (sanitised message only). */
export interface RegistryActivityJob {
  id: string;
  project_id: string;
  image_reference: string;
  status: string;
  outcome: string | null;
  error_message: string | null;
  created_at: string;
  finished_at: string | null;
}

/** GET /container/registries/{id}: ownership, effective status and derived activity; never credential material. */
export interface RegistryDetail extends ContainerRegistry {
  organization_id: string;
  status: "ok" | "disabled" | "not_allowed_by_operator";
  image_count: number;
  successful_scan_count: number;
  last_successful_access_at: string | null;
  latest_job: RegistryActivityJob | null;
  latest_failure: RegistryActivityJob | null;
}

export interface RegistryInput {
  name: string;
  host: string;
  auth_mode: RegistryAuthMode;
  credential_ref: string | null;
  is_enabled: boolean;
}

export interface ImageScanResult {
  id: string;
  scan_job_id: string;
  image_reference: string;
  tag: string | null;
  requested_digest: string | null;
  resolved_digest: string;
  index_digest: string | null;
  manifest_digest: string;
  config_digest: string;
  manifest_media_type: string;
  platform: string;
  layer_count: number;
  compressed_bytes: number;
  uncompressed_bytes: number;
  scanner: string;
  scanner_version: string | null;
  sbom_format: string;
  sbom_sha256: string;
  sbom_size: number;
  import_status: ImportStatus;
  import_error_code: string | null;
  sbom_document_id: string | null;
  imported_at: string | null;
  created_at: string;
  digest_changed: boolean;
}

export interface ImageDigest {
  digest: string;
  platform: string;
  tag: string | null;
  first_seen_at: string;
  last_seen_at: string;
  sbom_document_id: string | null;
  component_count: number | null;
  current: boolean;
}

export interface ImageJob {
  id: string;
  status: string;
  outcome: string | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ImageSummary {
  asset_id: string;
  name: string;
  reference: string;
  registry: string | null;
  repository: string | null;
  tag: string | null;
  pinned_digest: string | null;
  registry_status: RegistryStatus;
  criticality: string | null;
  exposure: string | null;
  current_digest: string | null;
  sbom_document_id: string | null;
  component_count: number | null;
  latest_result: ImageScanResult | null;
  latest_job: ImageJob | null;
  /** Active findings (open, confirmed, in progress) of the image in Finding Management, by severity. */
  findings?: ImageFindings | null;
}

export interface ImageFindings {
  open: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
}

export interface ImageDetail extends ImageSummary {
  results: ImageScanResult[];
  digests: ImageDigest[];
  jobs: ImageJob[];
}

export interface ImageList {
  items: ImageSummary[];
  total: number;
  limit: number;
  offset: number;
  feature: { enabled: boolean; operator_registries: boolean };
}

export interface ImportOutcome {
  result: ImageScanResult;
  document_id: string | null;
  archived_document_ids: string[];
  analysis: { started: boolean; analysis_id: string | null; code: string | null } | null;
}

export class ContainerInputError extends Error {}

const check = (ok: boolean, message: string) => {
  if (!ok) throw new ContainerInputError(message);
};
const guard = <T>(fn: () => Promise<T>): Promise<T> => {
  try {
    return fn();
  } catch (error) {
    return Promise.reject(error);
  }
};
const id = (value: string) => encodeURIComponent(value);

// ---------------------------------------------------------------- registries

export const listRegistries = (signal?: AbortSignal) => request<ContainerRegistry[]>(`${BASE}/registries`, { signal });

export const getRegistry = (registryId: string, signal?: AbortSignal) =>
  guard(() => {
    check(isUuid(registryId), "invalid registry id");
    return request<RegistryDetail>(`${BASE}/registries/${id(registryId)}`, { signal });
  });

function registryBody(input: RegistryInput) {
  const host = normaliseRegistryHost(input.host);
  check(input.name.trim().length > 0 && input.name.trim().length <= 100, "invalid name");
  check(host !== null, "invalid registry host");
  check(input.auth_mode === "anonymous" || (input.credential_ref !== null && CREDENTIAL_REF.test(input.credential_ref)),
        "invalid credential reference");
  return { name: input.name.trim(), host, auth_mode: input.auth_mode,
           credential_ref: input.auth_mode === "anonymous" ? null : input.credential_ref, is_enabled: input.is_enabled };
}

export const createRegistry = (input: RegistryInput) =>
  guard(() => request<ContainerRegistry>(`${BASE}/registries`, { method: "POST", body: registryBody(input) }));

export const updateRegistry = (registryId: string, input: Partial<Omit<RegistryInput, "host">>) =>
  guard(() => {
    check(isUuid(registryId), "invalid registry id");
    check(input.credential_ref == null || CREDENTIAL_REF.test(input.credential_ref), "invalid credential reference");
    return request<ContainerRegistry>(`${BASE}/registries/${id(registryId)}`, { method: "PATCH", body: input });
  });

export const deleteRegistry = (registryId: string) =>
  guard(() => {
    check(isUuid(registryId), "invalid registry id");
    return request<void>(`${BASE}/registries/${id(registryId)}`, { method: "DELETE" });
  });

// ---------------------------------------------------------------- images

export const IMAGE_SORTS = ["name", "last_scanned", "open_findings", "criticality"] as const;
export type ImageSort = (typeof IMAGE_SORTS)[number];
export const IMAGE_SCAN_STATES = ["scanned", "never_scanned"] as const;
export type ImageScanState = (typeof IMAGE_SCAN_STATES)[number];
export const IMAGE_CRITICALITIES = ["critical", "high", "medium", "low"] as const;
export type ImageCriticality = (typeof IMAGE_CRITICALITIES)[number];
export const IMAGE_PAGE_MAX = 100;

export interface ImageListParams {
  q?: string | null;
  scanState?: ImageScanState | "" | null;
  criticality?: ImageCriticality | "" | null;
  sort?: ImageSort;
  order?: "asc" | "desc";
  limit?: number;
  offset?: number;
}

/** A page of the project's container images (the backend bounds it to 100 and never queries per image). */
export const listImages = (projectId: string, params: ImageListParams = {}, signal?: AbortSignal) =>
  guard(() => {
    check(isUuid(projectId), "invalid project id");
    const { scanState, criticality, sort = "name", order = "asc", limit = 50, offset = 0 } = params;
    const q = params.q?.trim() || null;
    check(q === null || q.length <= 200, "search is limited to 200 characters");
    check(!scanState || (IMAGE_SCAN_STATES as readonly string[]).includes(scanState), "invalid scan state");
    check(!criticality || (IMAGE_CRITICALITIES as readonly string[]).includes(criticality), "invalid criticality");
    check((IMAGE_SORTS as readonly string[]).includes(sort) && (order === "asc" || order === "desc"), "invalid sort");
    check(Number.isInteger(limit) && limit >= 1 && limit <= IMAGE_PAGE_MAX && Number.isInteger(offset) && offset >= 0, "invalid page");
    return request<ImageList>(`${BASE}/images`, { signal, query: {
      project_id: projectId, q, scan_state: scanState || null, criticality: criticality || null, sort, order, limit, offset,
    } });
  });

export const getImage = (assetId: string, projectId: string, signal?: AbortSignal) =>
  guard(() => {
    check(isUuid(assetId) && isUuid(projectId), "invalid id");
    return request<ImageDetail>(`${BASE}/images/${id(assetId)}`, { signal, query: { project_id: projectId } });
  });

/** Imports the image SBOM into SBOM management and, by default, starts the project's vulnerability analysis. */
export const importScanResult = (resultId: string, projectId: string, analyse = true) =>
  guard(() => {
    check(isUuid(resultId) && isUuid(projectId), "invalid id");
    return request<ImportOutcome>(`${BASE}/scan-results/${id(resultId)}/import`, {
      method: "POST", query: { project_id: projectId, analyse: analyse ? "true" : "false" }, timeoutMs: 120_000,
    });
  });

export const exportImageVulnerabilities = (assetId: string, projectId: string, format: "csv" | "json") =>
  guard(() => {
    check(isUuid(assetId) && isUuid(projectId), "invalid id");
    check(format === "csv" || format === "json", "invalid format");
    const query = new URLSearchParams({ project_id: projectId, format }).toString();
    return requestBinary(`${BASE}/images/${id(assetId)}/vulnerabilities/export?${query}`, { method: "GET", timeoutMs: 120_000 });
  });

/** The image security report (PDF, analyst/admin; rate-limited like assessment reports). */
export const imageReport = (assetId: string, projectId: string) =>
  guard(() => {
    check(isUuid(assetId) && isUuid(projectId), "invalid id");
    const query = new URLSearchParams({ project_id: projectId }).toString();
    return requestBinary(`${BASE}/images/${id(assetId)}/report?${query}`, { method: "GET", timeoutMs: 120_000 });
  });
