/**
 * Project-wide SBOM component inventory (optional module "sbom", checkpoint 5C.2).
 * Source of truth: backend/app/modules/sbom/routes.py and schemas.py
 * (SbomInventory*, SbomComponent* models). Read-only.
 *
 *   GET /api/v1/sbom/components?project_id=&q=&component_type=&asset_id=&document_id=&include_files=&sort=&order=&limit=&offset=
 *       -> SbomInventoryPage            one entry per component version (identity_key)
 *   GET /api/v1/sbom/components/{identity_key}?project_id=&limit=&offset=
 *       -> SbomInventoryComponentDetail (limit/offset page the occurrences)
 *   GET /api/v1/sbom/components/{identity_key}/relationships?project_id=&direction=&limit=&offset=
 *       -> SbomInventoryRelationshipPage
 *
 * Status codes (backend): 401 no session; 403 platform operator; 404 project,
 * asset, document or component not visible ("Project not found", "Asset not
 * found", "SBOM document not found", "Component not found"); 422 invalid
 * parameters. Every call goes through the shared authenticated client, so
 * ApiError behaviour (status, message, raw detail) is unchanged.
 *
 * Inputs are checked here BEFORE any request with the backend's own rules
 * (utils/sbomInventory.ts): an invalid project id, identity key, search,
 * limit or offset never reaches the API. No organisation id is ever sent.
 */
import { request } from "./api.ts";
import {
  INVENTORY_MAX_LIMIT, INVENTORY_MAX_OFFSET, INVENTORY_MAX_SEARCH_LENGTH, isComponentTypeToken, isIdentityKey, isUuid,
} from "../utils/sbomInventory.ts";

const BASE = "/api/v1/sbom/components";

// ---------------------------------------------------------------- contract (schemas.py, field for field)

export type InventorySort = "name" | "documents" | "occurrences";
export type InventoryOrder = "asc" | "desc";
export type RelationshipDirection = "dependencies" | "dependents";

/** SbomInventoryLicense */
export interface SbomInventoryLicense { kind: string; value: string }

/** SbomInventoryChecksum */
export interface SbomInventoryChecksum { algorithm: string; value: string }

/** SbomInventoryItem: one component version; display values come from its most recent occurrence. */
export interface SbomInventoryItem {
  identity_key: string;
  name: string;
  group_name: string | null;
  version: string | null;
  component_type: string | null;
  purl: string | null;
  document_count: number;
  occurrence_count: number;
  licenses: SbomInventoryLicense[];
  licenses_truncated: boolean;
  first_seen_at: string;   // ISO date-time
  last_seen_at: string;    // ISO date-time
}

/** SbomInventoryPage */
export interface SbomInventoryPage {
  items: SbomInventoryItem[];
  total: number;
  limit: number;
  offset: number;
}

/** SbomComponentVersion: another version of the same package in the project. */
export interface SbomComponentVersion {
  identity_key: string;
  version: string | null;
  purl: string | null;
  document_count: number;
  last_seen_at: string;
}

/** SbomComponentOccurrence: the component in one active SBOM document. */
export interface SbomComponentOccurrence {
  component_id: string;
  sbom_document_id: string;
  document_name: string | null;
  file_name: string;
  original_format: string | null;
  serialization: string | null;
  specification_version: string | null;
  asset_id: string | null;
  asset_name: string | null;
  imported_at: string;
  ordinal: number;
  source_reference: string | null;
  name: string;
  version: string | null;
  group_name: string | null;
  component_type: string | null;
  purl: string | null;
  cpe: string | null;
  /** list[Any] in the schema: read with utils/sbomInventory.ts occurrenceLicenses(). */
  licenses: unknown[];
  /** list[Any] in the schema: read with utils/sbomInventory.ts occurrenceChecksums(). */
  checksums: unknown[];
}

/** SbomComponentOccurrencePage */
export interface SbomComponentOccurrencePage {
  items: SbomComponentOccurrence[];
  total: number;
  limit: number;
  offset: number;
}

/** SbomInventoryComponentDetail */
export interface SbomInventoryComponentDetail extends SbomInventoryItem {
  cpe: string | null;
  supplier: string | null;
  publisher: string | null;
  description: string | null;
  checksums: SbomInventoryChecksum[];
  checksums_truncated: boolean;
  other_versions: SbomComponentVersion[];
  other_versions_truncated: boolean;
  occurrences: SbomComponentOccurrencePage;
}

/** SbomInventoryRelationship. `resolution` is "resolved" or "unresolved" (typed `str` in the schema). */
export interface SbomInventoryRelationship {
  relationship_type: string;
  resolution: string;
  related_identity_key: string | null;
  related_reference: string;
  related_name: string | null;
  related_version: string | null;
  related_group_name: string | null;
  related_component_type: string | null;
  related_purl: string | null;
  document_count: number;
}

/** SbomInventoryRelationshipPage. `direction` echoes the request (typed `str` in the schema). */
export interface SbomInventoryRelationshipPage {
  direction: string;
  items: SbomInventoryRelationship[];
  total: number;
  limit: number;
  offset: number;
}

// ---------------------------------------------------------------- requests

export interface InventoryListParams {
  projectId: string;
  q?: string | null;
  /** Backend parameter `component_type` (the URL filter is called `type`; see utils/sbomInventory.ts). */
  componentType?: string | null;
  assetId?: string | null;
  documentId?: string | null;
  sort?: InventorySort | null;
  /** Omitted: the backend default (asc for name, desc for the counts). */
  order?: InventoryOrder | null;
  limit?: number;
  offset?: number;
  /** Backend `include_files`: list `file` components too (default: packages only). */
  includeFiles?: boolean;
}

export interface PageParams { projectId: string; limit?: number; offset?: number }
export interface RelationshipParams extends PageParams { direction?: RelationshipDirection }

/** Raised before any request when an argument breaks the backend's own validation rules. */
export class InventoryInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InventoryInputError";
  }
}

function check(condition: boolean, message: string): void {
  if (!condition) throw new InventoryInputError(message);
}

function checkPage(limit: number, offset: number): void {
  check(Number.isInteger(limit) && limit >= 1 && limit <= INVENTORY_MAX_LIMIT, `limit must be an integer from 1 to ${INVENTORY_MAX_LIMIT}`);
  check(Number.isInteger(offset) && offset >= 0 && offset <= INVENTORY_MAX_OFFSET, `offset must be an integer from 0 to ${INVENTORY_MAX_OFFSET}`);
}

function checkProject(projectId: string): void {
  check(isUuid(projectId), "invalid project id");
}

function componentPath(identityKey: string, suffix = ""): string {
  check(isIdentityKey(identityKey), "invalid component identity key");
  return `${BASE}/${encodeURIComponent(identityKey)}${suffix}`;
}

/** One page of the project inventory. Empty optional filters are not sent. */
export function listSbomInventory(params: InventoryListParams, signal?: AbortSignal): Promise<SbomInventoryPage> {
  const { projectId, componentType, assetId, documentId, sort, order, limit = 50, offset = 0, includeFiles = false } = params;
  const q = params.q?.trim() || null;
  try {
    checkProject(projectId);
    check(q === null || q.length <= INVENTORY_MAX_SEARCH_LENGTH, `search is limited to ${INVENTORY_MAX_SEARCH_LENGTH} characters`);
    check(!componentType || isComponentTypeToken(componentType), "invalid component type");
    check(!assetId || isUuid(assetId), "invalid asset id");
    check(!documentId || isUuid(documentId), "invalid SBOM document id");
    checkPage(limit, offset);
  } catch (error) {
    return Promise.reject(error);
  }
  return request<SbomInventoryPage>(BASE, {
    signal,
    query: {
      project_id: projectId, q, component_type: componentType || null, asset_id: assetId || null, document_id: documentId || null,
      sort: sort || null, order: order || null, limit, offset, include_files: includeFiles ? "true" : null,
    },
  });
}

/** One component version: metadata, licences, checksums, other versions and a page of occurrences. */
export function getSbomInventoryComponent(identityKey: string, { projectId, limit = 50, offset = 0 }: PageParams,
                                          signal?: AbortSignal): Promise<SbomInventoryComponentDetail> {
  let path: string;
  try {
    path = componentPath(identityKey);
    checkProject(projectId);
    checkPage(limit, offset);
  } catch (error) {
    return Promise.reject(error);
  }
  return request<SbomInventoryComponentDetail>(path, { signal, query: { project_id: projectId, limit, offset } });
}

/** Relationships of a component version across documents: what it depends on, or what depends on it. */
export function listSbomComponentRelationships(identityKey: string,
                                               { projectId, direction = "dependencies", limit = 50, offset = 0 }: RelationshipParams,
                                               signal?: AbortSignal): Promise<SbomInventoryRelationshipPage> {
  let path: string;
  try {
    path = componentPath(identityKey, "/relationships");
    checkProject(projectId);
    check(direction === "dependencies" || direction === "dependents", "invalid relationship direction");
    checkPage(limit, offset);
  } catch (error) {
    return Promise.reject(error);
  }
  return request<SbomInventoryRelationshipPage>(path, { signal, query: { project_id: projectId, direction, limit, offset } });
}
