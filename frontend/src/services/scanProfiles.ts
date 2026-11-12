/**
 * Scan profiles — read-only over HTTP (seeded by migration). Source of truth:
 * app/api/routes/scan_profiles.py, schemas/scan_profile.py, services/scan_profile_service.py.
 *
 *   GET /api/v1/scan-profiles?module=&include_disabled=   analyst, admin → ScanProfile[]
 *   GET /api/v1/scan-profiles/{id}                        analyst, admin → ScanProfile; 404
 *
 * `supported_asset_types` is computed server-side as the intersection of the
 * adapter's capabilities and the module's allowed asset types; the frontend
 * uses it as-is and never derives its own compatibility rule.
 * `adapter_implemented=false` means the profile is registered but its tool
 * refuses to run (planned integration). There are no create/update/delete routes.
 */
import { request } from "./api.ts";
import type { AssetType, ScanModule } from "./assets.ts";

export type { ScanModule };

export interface ScanProfile {
  id: string;
  key: string;
  name: string;
  description: string | null;
  module: ScanModule;
  scanner_adapter: string;
  adapter_implemented: boolean;
  /** Asset-type values as strings: the module map can list types not yet registrable (e.g. "host"). */
  supported_asset_types: Array<AssetType | string>;
  /** The module's closed config schema with the profile's defaults (e.g. max_duration_minutes, mode, port_set). */
  config: Record<string, string | number | boolean | string[]>;
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ProfileListParams { module?: ScanModule | ""; include_disabled?: boolean }

const BASE = "/api/v1/scan-profiles";

export const listScanProfiles = (params: ProfileListParams = {}, signal?: AbortSignal) =>
  request<ScanProfile[]>(BASE, { query: { module: params.module || undefined, include_disabled: params.include_disabled ? "true" : undefined }, signal });

export const getScanProfile = (id: string, signal?: AbortSignal) => request<ScanProfile>(`${BASE}/${encodeURIComponent(id)}`, { signal });
