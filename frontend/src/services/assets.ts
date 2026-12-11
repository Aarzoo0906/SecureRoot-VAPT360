/**
 * Assets: typed wrappers over the backend (source of truth: app/api/routes/assets.py,
 * routes/scope.py, schemas/asset.py, schemas/scope.py, services/asset_service.py).
 *
 *   POST   /api/v1/projects/{project_id}/assets   admin → 201 Asset
 *          body AssetCreate {name, asset_type, target, description?, attributes?}; project from the URL only
 *          422 per-type target/attribute rules; 404 unknown project
 *          409 "An asset with this target already exists in this project" (case-insensitive)
 *   GET    /api/v1/projects/{project_id}/assets?limit&offset   analyst, admin → Asset[] (no total)
 *   GET    /api/v1/assets/{id}                    analyst, admin → Asset; 404
 *   PATCH  /api/v1/assets/{id}                    admin → Asset; {name?, target?, description?, attributes?}
 *          asset_type cannot change; target/attributes re-validated against the stored type (422);
 *          attributes must be an object (send {} to clear); 409 duplicate target
 *   DELETE /api/v1/assets/{id}                    admin → 204; 409 "Asset has N scan job(s), N finding(s) and
 *          N scope entr(y|ies); it cannot be deleted while assessment history or authorization history exists"
 *   GET    /api/v1/assets/{id}/authorization-status?module=   analyst, admin → AssetAuthorizationStatus
 *          read-only decision: may this asset be scanned right now, and why (not)
 *
 * Registration never approves anything: `is_in_scope` defaults to false and
 * is only changed by the authorization workflow; the inventory API cannot
 * write it. The authorization-status endpoint is the authoritative answer.
 */
import { request } from "./api.ts";

/** Registrable types: the four assessment categories (web, API, mobile, network). */
export type RegistrableAssetType = "domain" | "ip_address" | "network_range" | "web_application" | "api" | "mobile_application"
  // Phase 3: registrable only while the "container-scanning" module is enabled (never listed in ASSET_TYPES).
  | "container_image";
/**
 * Retired cloud types. The backend keeps these enum values for historical
 * rows, so the API may still return them; the UI only displays them and
 * never offers them for registration.
 */
export type RetiredAssetType = "cloud_account" | "kubernetes_cluster";
/** Any asset type the API may return (registrable plus retired historical values). */
export type AssetType = RegistrableAssetType | RetiredAssetType;
export const ASSET_TYPES: readonly RegistrableAssetType[] = ["domain", "ip_address", "network_range", "web_application", "api", "mobile_application"];
/** Phase 3: the container image type, offered only while the "container-scanning" module is enabled. */
export const CONTAINER_ASSET_TYPE = "container_image" as const;
/** The types a registration form may offer, given whether container scanning is enabled. */
export const registrableAssetTypes = (containerScanning: boolean): readonly RegistrableAssetType[] =>
  containerScanning ? [...ASSET_TYPES, CONTAINER_ASSET_TYPE] : ASSET_TYPES;
export const RETIRED_ASSET_TYPES: readonly RetiredAssetType[] = ["cloud_account", "kubernetes_cluster"];
export const isRegistrableAssetType = (type: string): type is RegistrableAssetType =>
  (ASSET_TYPES as readonly string[]).includes(type) || type === CONTAINER_ASSET_TYPE;

/** Scalar-only attributes (≤20 keys, ≤500 chars each, ≤4 KiB, no credential-like keys). */
export type AssetAttributes = Record<string, string | number | boolean | null>;

export interface Asset {
  id: string;
  project_id: string;
  name: string;
  asset_type: AssetType;
  target: string;
  description: string | null;
  attributes: AssetAttributes;
  /** Cached "approved for assessment right now"; see getAssetAuthorizationStatus for the reasoned decision. */
  is_in_scope: boolean;
  /** Phase 2 completion: contextual-risk inputs; null = unknown (never assumed safe). */
  criticality?: AssetCriticality | null;
  exposure?: AssetExposure | null;
  created_at: string;
  updated_at: string;
}

export const ASSET_CRITICALITIES = ["critical", "high", "medium", "low"] as const;
export type AssetCriticality = (typeof ASSET_CRITICALITIES)[number];
export const ASSET_EXPOSURES = ["internet_facing", "internal", "isolated"] as const;
export type AssetExposure = (typeof ASSET_EXPOSURES)[number];

export interface AssetCreate {
  name: string;
  asset_type: RegistrableAssetType;
  target: string;
  description?: string | null;
  attributes?: AssetAttributes;
  criticality?: AssetCriticality | null;
  exposure?: AssetExposure | null;
}

/** PATCH body: `asset_type` is not changeable; `attributes` replaces the whole object ({} clears). */
export interface AssetUpdate {
  name?: string;
  target?: string;
  description?: string | null;
  attributes?: AssetAttributes;
  /** null marks the value unknown again (audited before/after). */
  criticality?: AssetCriticality | null;
  exposure?: AssetExposure | null;
}

/** The four active assessment modules. */
export type ActiveScanModule = "web" | "api" | "mobile" | "network" | "container";
/** Retired cloud modules: historical jobs/profiles only, never selectable. */
export type RetiredScanModule = "public_cloud" | "private_cloud";
/** Phase 2 completion: evidence-only jobs of promoted SBOM findings (display only). */
export type EvidenceScanModule = "sbom";
/** Any module the API may return (active plus retired historical values). */
export type ScanModule = ActiveScanModule | RetiredScanModule | EvidenceScanModule;
/** The four core modules offered everywhere; "container" (Phase 3) only appears through its own module pages. */
export const ACTIVE_SCAN_MODULES: readonly ActiveScanModule[] = ["web", "api", "mobile", "network"];
export type AuthorizationStatus = "draft" | "active" | "revoked";
export type DecisionReason = "approved" | "no_authorization" | "asset_excluded" | "not_in_scope" | "asset_type_unsupported"
  // Day 2: the target's address overlaps an excluded IP/range (any asset).
  | "target_overlaps_exclusion";

export interface AuthorizationEvaluation {
  authorization_id: string;
  reference: string;
  status: AuthorizationStatus;
  outcome: string;
  detail: string;
}

export interface AssetAuthorizationStatus {
  asset_id: string;
  project_id: string;
  asset_type: AssetType;
  target: string;
  scan_module: ScanModule | null;
  approved: boolean;
  reason: DecisionReason;
  detail: string;
  authorization_id: string | null;
  authorization_reference: string | null;
  approval_id: string | null;
  approval_version: number | null;
  approved_by_id: string | null;
  approved_at: string | null;
  evaluated_at: string;
  evaluations: AuthorizationEvaluation[];
}

export interface ListParams { limit?: number; offset?: number }
export const MAX_ASSET_PAGE = 200;

const BASE = "/api/v1/assets";
const path = (assetId: string) => `${BASE}/${encodeURIComponent(assetId)}`;

export const listProjectAssets = (projectId: string, params: ListParams = {}, signal?: AbortSignal) =>
  request<Asset[]>(`/api/v1/projects/${encodeURIComponent(projectId)}/assets`, { query: { ...params }, signal });

export const getAsset = (assetId: string, signal?: AbortSignal) => request<Asset>(path(assetId), { signal });

export const createAsset = (projectId: string, body: AssetCreate) =>
  request<Asset>(`/api/v1/projects/${encodeURIComponent(projectId)}/assets`, { method: "POST", body });

export const updateAsset = (assetId: string, body: AssetUpdate) => request<Asset>(path(assetId), { method: "PATCH", body });

/** Resolves to undefined on 204; 409 when scan, finding or scope history exists. */
export const deleteAsset = (assetId: string) => request<void>(path(assetId), { method: "DELETE" });

export const getAssetAuthorizationStatus = (assetId: string, module?: ScanModule, signal?: AbortSignal) =>
  request<AssetAuthorizationStatus>(`${path(assetId)}/authorization-status`, { query: { module }, signal });
