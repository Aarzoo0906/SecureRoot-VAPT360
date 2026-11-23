/**
 * Mobile artifacts (Day 2 mobile module). Source of truth:
 * backend/app/api/routes/mobile.py, schemas/mobile_artifact.py.
 *
 *   POST   /api/v1/assets/{asset_id}/mobile-artifacts?file_name=   analyst, admin → 201 MobileArtifact
 *          raw APK body (application/vnd.android.package-archive); 413 too large; 415 wrong type;
 *          422 not a valid APK / zip bomb / IPA / non-mobile asset; 409 same APK already uploaded
 *   GET    /api/v1/assets/{asset_id}/mobile-artifacts              analyst, admin → MobileArtifact[]
 *   GET    /api/v1/mobile-artifacts/{id}                           analyst, admin → MobileArtifact
 *   DELETE /api/v1/mobile-artifacts/{id}                           admin → 204; 409 used by a queued/running job
 *
 * The binary is never returned by the API.
 */
import { request, requestUpload } from "./api.ts";

export interface MobileArtifact {
  id: string;
  project_id: string;
  asset_id: string;
  uploaded_by_id: string | null;
  file_name: string;
  platform: string;
  size_bytes: number;
  sha256: string;
  entry_count: number;
  uncompressed_bytes: number;
  created_at: string;
}

export const APK_CONTENT_TYPE = "application/vnd.android.package-archive";

const assetPath = (assetId: string) => `/api/v1/assets/${encodeURIComponent(assetId)}/mobile-artifacts`;

export const listMobileArtifacts = (assetId: string, signal?: AbortSignal) =>
  request<MobileArtifact[]>(assetPath(assetId), { signal });

export const uploadMobileArtifact = (assetId: string, file: Blob, fileName: string, signal?: AbortSignal) =>
  requestUpload<MobileArtifact>(assetPath(assetId), { body: file, contentType: APK_CONTENT_TYPE, query: { file_name: fileName }, signal });

export const deleteMobileArtifact = (artifactId: string) =>
  request<void>(`/api/v1/mobile-artifacts/${encodeURIComponent(artifactId)}`, { method: "DELETE" });
