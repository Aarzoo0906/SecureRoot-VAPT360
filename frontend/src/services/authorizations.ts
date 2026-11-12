/**
 * Authorizations, scope entries and approvals — typed wrappers over the
 * backend (source of truth: app/api/routes/authorizations.py, routes/scope.py,
 * schemas/authorization.py, schemas/scope.py; see docs/day-19-backend-hardening-report.md).
 *
 *   POST   /api/v1/projects/{project_id}/authorizations        admin → 201; 409 duplicate reference per project
 *   GET    /api/v1/projects/{project_id}/authorizations?limit&offset&status=   analyst, admin → Authorization[] (no total)
 *          status ∈ draft|pending|active|expired|revoked (derived server-side)
 *   GET    /api/v1/authorizations/{id}                          analyst, admin
 *   PATCH  /api/v1/authorizations/{id}                          admin; any change invalidates the current approval; 409 if revoked
 *   POST   /api/v1/authorizations/{id}/revoke                   admin; {reason} required; irreversible
 *   POST   /api/v1/authorizations/{id}/scope                    admin; {asset_id, decision, reason?}; reason required when excluded;
 *                                                               422 asset from another project; 409 asset already has an entry / revoked
 *   GET    /api/v1/authorizations/{id}/scope                    analyst, admin → ScopeEntry[]
 *   DELETE /api/v1/authorizations/{id}/scope/{entry_id}         admin → 204; invalidates approval
 *   POST   /api/v1/authorizations/{id}/approve                  admin, no body → 201 ScopeApproval;
 *                                                               409 revoked / not active / expired / already approved / no entries
 *   GET    /api/v1/authorizations/{id}/approvals                analyst, admin → ScopeApproval[] newest first
 *
 * Datetimes are timezone-aware ISO strings (the backend rejects naive values).
 * Roles are global: viewers receive 403 from every route here.
 */
import { request } from "./api.ts";
import type { AssetType } from "./assets.ts";

/** Stored status; `revoked` cannot be set through create/update. */
export type AuthorizationStatus = "draft" | "active" | "revoked";
/** Derived lifecycle reported by the backend (`effective_status`); expiry is never stored. */
export type EffectiveStatus = "draft" | "pending" | "active" | "expired" | "revoked";
export const EFFECTIVE_STATUSES: readonly EffectiveStatus[] = ["draft", "pending", "active", "expired", "revoked"];
export type ScopeDecision = "included" | "excluded";

export interface Authorization {
  id: string;
  project_id: string;
  reference: string;
  authorized_party: string;
  authorized_by_name: string;
  valid_from: string;
  valid_until: string;
  document_reference: string | null;
  status: AuthorizationStatus;
  effective_status: EffectiveStatus;
  created_by_id: string | null;
  revoked_at: string | null;
  revoked_by_id: string | null;
  revoke_reason: string | null;
  current_approval_id: string | null;
  current_approval_version: number | null;
  created_at: string;
  updated_at: string;
}

export interface AuthorizationCreate {
  reference: string;
  authorized_party: string;
  authorized_by_name: string;
  valid_from: string;
  valid_until: string;
  document_reference?: string | null;
  status?: "draft" | "active";
}

/** PATCH: only present keys change; `document_reference: null` clears it. */
export type AuthorizationUpdate = Partial<AuthorizationCreate>;

export interface AuthorizationRevoke { reason: string }

export interface ScopeEntry {
  id: string;
  authorization_id: string;
  project_id: string;
  asset_id: string;
  asset_type: AssetType;
  asset_target: string;
  decision: ScopeDecision;
  reason: string | null;
  created_by_id: string | null;
  created_at: string;
}

export interface ScopeEntryCreate {
  asset_id: string;
  decision: ScopeDecision;
  reason?: string | null;
}

export interface ScopeApproval {
  id: string;
  authorization_id: string;
  version: number;
  approved_by_id: string | null;
  approved_by_name: string;
  approved_by_email: string;
  approved_at: string;
  authorization_snapshot: {
    reference: string; authorized_party: string; authorized_by_name: string;
    valid_from: string; valid_until: string; document_reference: string | null; status: string;
  };
  entries_snapshot: { entry_id: string; asset_id: string; asset_type: AssetType; target: string; decision: ScopeDecision; reason: string | null }[];
  invalidated_at: string | null;
  invalidation_reason: string | null;
  is_current: boolean;
}

export interface ListParams { limit?: number; offset?: number; status?: EffectiveStatus | "" }
export const MAX_AUTHORIZATION_PAGE = 200;

const BASE = "/api/v1/authorizations";
const path = (id: string) => `${BASE}/${encodeURIComponent(id)}`;

export const listProjectAuthorizations = (projectId: string, params: ListParams = {}, signal?: AbortSignal) =>
  request<Authorization[]>(`/api/v1/projects/${encodeURIComponent(projectId)}/authorizations`, { query: { ...params }, signal });

export const getAuthorization = (id: string, signal?: AbortSignal) => request<Authorization>(path(id), { signal });

export const createAuthorization = (projectId: string, body: AuthorizationCreate) =>
  request<Authorization>(`/api/v1/projects/${encodeURIComponent(projectId)}/authorizations`, { method: "POST", body });

export const updateAuthorization = (id: string, body: AuthorizationUpdate) => request<Authorization>(path(id), { method: "PATCH", body });

export const revokeAuthorization = (id: string, body: AuthorizationRevoke) =>
  request<Authorization>(`${path(id)}/revoke`, { method: "POST", body });

export const listScopeEntries = (id: string, signal?: AbortSignal) => request<ScopeEntry[]>(`${path(id)}/scope`, { signal });

export const addScopeEntry = (id: string, body: ScopeEntryCreate) => request<ScopeEntry>(`${path(id)}/scope`, { method: "POST", body });

export const removeScopeEntry = (id: string, entryId: string) =>
  request<void>(`${path(id)}/scope/${encodeURIComponent(entryId)}`, { method: "DELETE" });

/** No request body by design: approval is of the scope as it stands now. */
export const approveScope = (id: string) => request<ScopeApproval>(`${path(id)}/approve`, { method: "POST" });

export const listApprovals = (id: string, signal?: AbortSignal) => request<ScopeApproval[]>(`${path(id)}/approvals`, { signal });
