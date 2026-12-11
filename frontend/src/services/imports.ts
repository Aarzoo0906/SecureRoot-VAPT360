/**
 * Report import (2026-11-26):
 *
 *   POST /api/v1/projects/{project_id}/assets/{asset_id}/imports/greenbone
 *        analyst or admin; raw XML body (application/xml), at most 10 MiB;
 *        the asset must be approved for the network module, exactly as for a
 *        scan. Nothing is executed and the file is not stored. → 201
 *        { scan_job, summary } — the import is recorded as a completed scan job.
 */
import { requestUpload } from "./api.ts";
import type { ScanJob } from "./scanJobs.ts";

export interface ImportResult {
  scan_job: ScanJob;
  summary: Record<string, string | number | boolean | null>;
}

export const GREENBONE_CONTENT_TYPE = "application/xml";

export const greenboneImportPath = (projectId: string, assetId: string) =>
  `/api/v1/projects/${encodeURIComponent(projectId)}/assets/${encodeURIComponent(assetId)}/imports/greenbone`;

export const importGreenboneReport = (projectId: string, assetId: string, file: Blob, signal?: AbortSignal) =>
  requestUpload<ImportResult>(
    greenboneImportPath(projectId, assetId),
    { body: file, contentType: GREENBONE_CONTENT_TYPE, signal },
  );
