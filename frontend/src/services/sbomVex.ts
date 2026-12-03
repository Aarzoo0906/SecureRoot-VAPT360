/**
 * VEX API (Phase 2B). Mounted by the backend only while the "sbom-vex" module is
 * enabled (FEATURE_SBOM_VEX_ENABLED with the SBOM and vulnerability modules).
 *
 *   POST  /api/v1/sbom/vex/documents?project_id=&file_name=        raw JSON body (<= 5 MiB)
 *   GET   /api/v1/sbom/vex/documents?project_id=&import_status=&lifecycle=&format=&q=&limit=&offset=
 *   GET   /api/v1/sbom/vex/documents/{id}?project_id=
 *   POST  /api/v1/sbom/vex/documents/{id}/withdraw?project_id=    {reason}
 *   POST  /api/v1/sbom/vex/documents/{id}/correlate?project_id=
 *   GET   /api/v1/sbom/vex/statements?project_id=&document_id=&status=&correlation=&q=&identity_key=&vulnerability=
 *   GET   /api/v1/sbom/vex/statements/{id}?project_id=
 *   GET   /api/v1/sbom/vex/reconciliation?project_id=&status=&source=&review_required=&conflict=&q=
 *   GET   /api/v1/sbom/vex/vulnerabilities/{vuln_id}?project_id=
 *   GET   /api/v1/sbom/vex/components/{identity_key}?project_id=
 *   GET   /api/v1/sbom/vex/overview?project_id=      GET /api/v1/sbom/vex/status?project_id=
 *   POST  /api/v1/sbom/vex/decisions?project_id=     PATCH /decisions/{id}     POST /decisions/{id}/reopen
 *   GET   /api/v1/sbom/vex/decisions/{id}/history?project_id=
 *
 * Inputs are validated before any request; an invalid value rejects with
 * VexInputError and never reaches the API. All text from VEX documents
 * (author, impact and action statements, details) is plain text.
 */
import { request, requestUpload } from "./api.ts";
import { isIdentityKey, isUuid } from "../utils/sbomInventory.ts";
import { isVulnerabilityId } from "../utils/sbomVulnerabilities.ts";
import {
  CORRELATION_STATUSES, EFFECTIVE_SOURCES, isReviewState, isVexStatus, VEX_MAX_LIMIT, VEX_MAX_OFFSET, VEX_MAX_REASON, VEX_MAX_SEARCH_LENGTH,
  VEX_MAX_UPLOAD_BYTES, type CorrelationStatus, type DecisionBody, type EffectiveSource, type ReviewState, type VexIssue, type VexStatus,
} from "../utils/sbomVex.ts";

const BASE = "/api/v1/sbom/vex";
export const VEX_UPLOAD_TIMEOUT_MS = 180_000;

// ---------------------------------------------------------------- contract (backend schemas.py)

export interface VexDocument {
  id: string;
  project_id: string;
  file_name: string;
  media_type: string | null;
  file_size: number;
  document_sha256: string;
  /** queued/processing: asynchronous import in progress (Phase 2 completion); poll getVexDocument until terminal. */
  import_status: "queued" | "processing" | "completed" | "failed";
  format: "cyclonedx" | "openvex" | null;
  spec_version: string | null;
  source_document_id: string | null;
  source_version: number | null;
  author: string | null;
  author_role: string | null;
  publisher: string | null;
  issued_at: string | null;
  source_updated_at: string | null;
  provenance: "unverified";
  lifecycle_status: "active" | "superseded" | "withdrawn";
  superseded_by_id: string | null;
  withdrawn_at: string | null;
  withdrawal_reason: string | null;
  statement_count: number;
  correlated_at: string | null;
  uploaded_by_id: string | null;
  created_at: string;
  processing_started_at?: string | null;
  processing_finished_at?: string | null;
  /** Fixed code of a failed import (a validation code, document_version_exists, import_failed, abandoned). */
  error_code?: string | null;
  /** The withdrawn document whose exact bytes this document re-imports. */
  reimport_of_id?: string | null;
  /** Queued/processing longer than the abandonment limit (the service restarted); it will be marked failed. */
  stalled?: boolean;
}

export interface VexDocumentDetail extends VexDocument {
  validation_errors: VexIssue[];
  validation_warnings: VexIssue[];
  correlation: Partial<Record<CorrelationStatus, number>>;
}

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }

export interface ComponentRef {
  identity_key: string;
  match_method?: string | null;
  name?: string | null;
  version?: string | null;
  purl?: string | null;
  cpe?: string | null;
}

export interface VexStatement {
  id: string;
  document_id: string;
  ordinal: number;
  vulnerability_id: string;
  vulnerability_aliases: string[];
  canonical_id: string;
  vulnerability_resolution: string;
  product_ref: string;
  product_purl: string | null;
  product_cpe: string | null;
  status: VexStatus;
  status_source: string;
  justification: string | null;
  justification_source: string | null;
  impact_statement: string | null;
  action_statement: string | null;
  detail: string | null;
  responses: string[];
  statement_timestamp: string | null;
  correlation_status: CorrelationStatus;
  correlation_reason: string | null;
  document_format: string | null;
  document_author: string | null;
  document_lifecycle: string | null;
  components: ComponentRef[];
}

export interface VexStatementDetail extends VexStatement { source_statement: Record<string, unknown> }

export interface VexDecision {
  id: string;
  canonical_id: string;
  identity_key: string;
  status: VexStatus;
  justification: string | null;
  state: "decided" | "reopened";
  comment: string | null;
  evidence_refs: string[];
  remediation: string | null;
  statement_id: string | null;
  statement_verdict: "accepted" | "rejected" | null;
  decided_by_id: string | null;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface VexDecisionEvent extends Omit<VexDecision, "id" | "canonical_id" | "identity_key" | "decided_by_id" | "updated_at"> {
  action: "created" | "updated" | "reopened";
  actor_id: string | null;
}

export interface PairStatement {
  id: string;
  document_id: string;
  status: VexStatus;
  justification: string | null;
  publisher: string;
  effective_at: string | null;
  imported_at: string;
  superseded_by_newer: boolean;
  /** By the current analyst decision; "unreviewed" = imported, unverified, advisory. */
  review: "unreviewed" | "accepted" | "rejected";
}

export interface VexPair {
  canonical_id: string;
  identity_key: string;
  component: ComponentRef | null;
  match_class: "confirmed" | "probable" | "insufficient_information" | null;
  match_sources: string[];
  statements: PairStatement[];
  vex_status: VexStatus | null;
  conflict: boolean;
  effective_status: VexStatus | null;
  effective_source: EffectiveSource;
  review_state: ReviewState;
  decision: VexDecision | null;
  review_required: boolean;
  review_reasons: string[];
  explanation: string;
}

export interface ReconciliationPage extends Page<VexPair> {
  analysis_id: string | null;
  analysis_completed_at: string | null;
  counts: Record<string, number>;
}

export interface Intelligence {
  canonical_id: string;
  identifiers: Record<string, string[]>;
  sources: Array<Record<string, unknown>>;
  latest_source_import_at: string | null;
  catalogue_snapshot_at: string | null;
  conflicts: Array<Record<string, unknown>>;
}

export interface VulnerabilityVex { canonical_id: string; pairs: VexPair[]; statements: VexStatement[]; intelligence: Intelligence }
export interface ComponentVex { identity_key: string; component: ComponentRef | null; pairs: VexPair[]; statements: VexStatement[] }

export interface VexOverview {
  documents: Record<string, number>;
  statements_by_status: Record<string, number>;
  correlation: Record<string, number>;
  components_by_status: Record<string, number>;
  conflicts: number;
  review_required: number;
  unreviewed_matches: number;
  awaiting_review: number;
  review_states: Record<string, number>;
  recent_documents: VexDocument[];
  correlation_stale: boolean;
  analysis_completed_at: string | null;
}

export interface VexStatusInfo {
  supported_formats: Array<{ format: string; versions: string; serialization: string }>;
  provenance: "unverified";
  signature_verification: false;
  documents: Record<string, number>;
  latest_import_at: string | null;
  latest_inventory_import_at: string | null;
  correlation_stale: boolean;
}

// ---------------------------------------------------------------- validation

export class VexInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VexInputError";
  }
}

function check(condition: boolean, message: string): void {
  if (!condition) throw new VexInputError(message);
}

function guard<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return fn();
  } catch (error) {
    return Promise.reject(error);
  }
}

const project = (projectId: string) => {
  check(isUuid(projectId), "invalid project id");
  return { project_id: projectId };
};
const id = (value: string, what: string) => {
  check(isUuid(value), `invalid ${what} id`);
  return encodeURIComponent(value);
};
const page = (limit: number, offset: number) => {
  check(Number.isInteger(limit) && limit >= 1 && limit <= VEX_MAX_LIMIT, "invalid limit");
  check(Number.isInteger(offset) && offset >= 0 && offset <= VEX_MAX_OFFSET, "invalid offset");
  return { limit, offset };
};
const search = (q: string | null | undefined) => {
  check(q == null || q === "" || (q.trim().length > 0 && q.length <= VEX_MAX_SEARCH_LENGTH), "invalid search");
  return q?.trim() || undefined;
};

// ---------------------------------------------------------------- documents

/** Upload: answers 202 with the QUEUED document (asynchronous import); poll getVexDocument until completed or failed.
 * `reimport` explicitly re-imports the exact bytes of a withdrawn document as a new, unreviewed document. */
export function uploadVexDocument(projectId: string, file: Blob, fileName: string, signal?: AbortSignal,
                                  reimport = false): Promise<VexDocumentDetail> {
  return guard(() => {
    const query = { ...project(projectId), file_name: fileName.slice(0, 255), ...(reimport ? { reimport: "true" } : {}) };
    check(file.size > 0 && file.size <= VEX_MAX_UPLOAD_BYTES, "invalid file size");
    return requestUpload<VexDocumentDetail>(`${BASE}/documents`, {
      body: file, contentType: "application/json", query, signal, timeoutMs: VEX_UPLOAD_TIMEOUT_MS,
    });
  });
}

export interface DocumentListParams {
  projectId: string;
  importStatus?: "queued" | "processing" | "completed" | "failed" | null;
  lifecycle?: "active" | "superseded" | "withdrawn" | null;
  q?: string | null;
  limit?: number;
  offset?: number;
}

export function listVexDocuments(p: DocumentListParams, signal?: AbortSignal): Promise<Page<VexDocument>> {
  return guard(() => request<Page<VexDocument>>(`${BASE}/documents`, {
    signal, query: { ...project(p.projectId), import_status: p.importStatus ?? undefined, lifecycle: p.lifecycle ?? undefined,
                     q: search(p.q), ...page(p.limit ?? 50, p.offset ?? 0) },
  }));
}

export function getVexDocument(documentId: string, projectId: string, signal?: AbortSignal): Promise<VexDocumentDetail> {
  return guard(() => request<VexDocumentDetail>(`${BASE}/documents/${id(documentId, "document")}`, { signal, query: project(projectId) }));
}

export function withdrawVexDocument(documentId: string, projectId: string, reason: string | null): Promise<VexDocumentDetail> {
  return guard(() => {
    check(reason == null || reason.length <= VEX_MAX_REASON, "reason too long");
    return request<VexDocumentDetail>(`${BASE}/documents/${id(documentId, "document")}/withdraw`, {
      method: "POST", query: project(projectId), body: { reason: reason?.trim() || null },
    });
  });
}

export function correlateVexDocument(documentId: string, projectId: string): Promise<VexDocumentDetail> {
  return guard(() => request<VexDocumentDetail>(`${BASE}/documents/${id(documentId, "document")}/correlate`, {
    method: "POST", query: project(projectId),
  }));
}

// ---------------------------------------------------------------- statements

export interface StatementListParams {
  projectId: string;
  documentId?: string | null;
  status?: VexStatus | null;
  correlation?: CorrelationStatus | null;
  q?: string | null;
  identityKey?: string | null;
  vulnerability?: string | null;
  limit?: number;
  offset?: number;
}

export function listVexStatements(p: StatementListParams, signal?: AbortSignal): Promise<Page<VexStatement>> {
  return guard(() => {
    check(p.documentId == null || isUuid(p.documentId), "invalid document id");
    check(p.status == null || isVexStatus(p.status), "invalid status");
    check(p.correlation == null || (CORRELATION_STATUSES as readonly string[]).includes(p.correlation), "invalid correlation");
    check(p.identityKey == null || isIdentityKey(p.identityKey), "invalid component identity key");
    check(p.vulnerability == null || isVulnerabilityId(p.vulnerability), "invalid vulnerability id");
    return request<Page<VexStatement>>(`${BASE}/statements`, {
      signal, query: { ...project(p.projectId), document_id: p.documentId ?? undefined, status: p.status ?? undefined,
                       correlation: p.correlation ?? undefined, q: search(p.q), identity_key: p.identityKey ?? undefined,
                       vulnerability: p.vulnerability ?? undefined, ...page(p.limit ?? 50, p.offset ?? 0) },
    });
  });
}

export function getVexStatement(statementId: string, projectId: string, signal?: AbortSignal): Promise<VexStatementDetail> {
  return guard(() => request<VexStatementDetail>(`${BASE}/statements/${id(statementId, "statement")}`, { signal, query: project(projectId) }));
}

// ---------------------------------------------------------------- reconciliation, intelligence, overview

export interface ReconciliationParams {
  projectId: string;
  status?: VexStatus | null;
  source?: EffectiveSource | null;
  reviewRequired?: boolean | null;
  conflict?: boolean | null;
  reviewState?: ReviewState | null;
  q?: string | null;
  limit?: number;
  offset?: number;
}

export function getReconciliation(p: ReconciliationParams, signal?: AbortSignal): Promise<ReconciliationPage> {
  return guard(() => {
    check(p.status == null || isVexStatus(p.status), "invalid status");
    check(p.source == null || (EFFECTIVE_SOURCES as readonly string[]).includes(p.source), "invalid source");
    check(p.reviewState == null || isReviewState(p.reviewState), "invalid review state");
    return request<ReconciliationPage>(`${BASE}/reconciliation`, {
      signal, query: { ...project(p.projectId), status: p.status ?? undefined, source: p.source ?? undefined,
                       review_required: p.reviewRequired == null ? undefined : String(p.reviewRequired),
                       conflict: p.conflict == null ? undefined : String(p.conflict), review_state: p.reviewState ?? undefined,
                       q: search(p.q), ...page(p.limit ?? 50, p.offset ?? 0) },
    });
  });
}

export function getVulnerabilityVex(vulnId: string, projectId: string, signal?: AbortSignal): Promise<VulnerabilityVex> {
  return guard(() => {
    check(isVulnerabilityId(vulnId), "invalid vulnerability id");
    return request<VulnerabilityVex>(`${BASE}/vulnerabilities/${encodeURIComponent(vulnId)}`, { signal, query: project(projectId) });
  });
}

export function getComponentVex(identityKey: string, projectId: string, signal?: AbortSignal): Promise<ComponentVex> {
  return guard(() => {
    check(isIdentityKey(identityKey), "invalid component identity key");
    return request<ComponentVex>(`${BASE}/components/${encodeURIComponent(identityKey)}`, { signal, query: project(projectId) });
  });
}

export function getVexOverview(projectId: string, signal?: AbortSignal): Promise<VexOverview> {
  return guard(() => request<VexOverview>(`${BASE}/overview`, { signal, query: project(projectId) }));
}

export function getVexStatus(projectId: string, signal?: AbortSignal): Promise<VexStatusInfo> {
  return guard(() => request<VexStatusInfo>(`${BASE}/status`, { signal, query: project(projectId) }));
}

// ---------------------------------------------------------------- decisions

export function createVexDecision(projectId: string, canonicalId: string, identityKey: string, body: DecisionBody): Promise<VexDecision> {
  return guard(() => {
    check(isVulnerabilityId(canonicalId), "invalid vulnerability id");
    check(isIdentityKey(identityKey), "invalid component identity key");
    check(body.statement_id == null || isUuid(body.statement_id), "invalid statement id");
    return request<VexDecision>(`${BASE}/decisions`, {
      method: "POST", query: project(projectId), body: { canonical_id: canonicalId, identity_key: identityKey, ...body },
    });
  });
}

export function updateVexDecision(projectId: string, decisionId: string, expectedVersion: number, body: DecisionBody): Promise<VexDecision> {
  return guard(() => {
    check(Number.isInteger(expectedVersion) && expectedVersion >= 1, "invalid version");
    check(body.statement_id == null || isUuid(body.statement_id), "invalid statement id");
    return request<VexDecision>(`${BASE}/decisions/${id(decisionId, "decision")}`, {
      method: "PATCH", query: project(projectId), body: { ...body, expected_version: expectedVersion },
    });
  });
}

export function reopenVexDecision(projectId: string, decisionId: string, expectedVersion: number, comment: string | null): Promise<VexDecision> {
  return guard(() => {
    check(Number.isInteger(expectedVersion) && expectedVersion >= 1, "invalid version");
    return request<VexDecision>(`${BASE}/decisions/${id(decisionId, "decision")}/reopen`, {
      method: "POST", query: project(projectId), body: { expected_version: expectedVersion, comment: comment?.trim() || null },
    });
  });
}

export function getVexDecisionHistory(projectId: string, decisionId: string, signal?: AbortSignal):
  Promise<{ decision: VexDecision; events: VexDecisionEvent[] }> {
  return guard(() => request<{ decision: VexDecision; events: VexDecisionEvent[] }>(
    `${BASE}/decisions/${id(decisionId, "decision")}/history`, { signal, query: project(projectId) }));
}
