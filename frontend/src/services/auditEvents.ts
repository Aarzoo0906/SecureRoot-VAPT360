/**
 * Audit events — source of truth: app/api/routes/audit.py, schemas/audit.py.
 *
 *   GET /api/v1/audit-events?project_id=&scan_job_id=&event_type=&limit=&offset=
 *       **admin only** (`require_admin`) → AuditEvent[] (array, no total);
 *       limit 1–500 (default 100), offset ≥ 0; 403 for analysts and viewers.
 *
 * The only place a network run's summary counters exist (`execution.completed`
 * metadata). Callers must gate on the admin role in the UI exactly as the
 * backend does and treat 403 as the normal answer for other roles.
 */
import { request } from "./api.ts";

export interface AuditEvent {
  id: string;
  occurred_at: string;
  event_type: string;
  actor_type: string;
  actor_id: string | null;
  worker_id: string | null;
  project_id: string | null;
  scan_job_id: string | null;
  asset_id: string | null;
  outcome: string;
  detail: string;
  metadata: Record<string, unknown>;
}

export interface AuditListParams {
  project_id?: string;
  scan_job_id?: string;
  event_type?: string;
  limit?: number;
  offset?: number;
}
export const MAX_AUDIT_PAGE = 500;

export const listAuditEvents = (params: AuditListParams = {}, signal?: AbortSignal) =>
  request<AuditEvent[]>("/api/v1/audit-events", { query: { ...params }, signal });
