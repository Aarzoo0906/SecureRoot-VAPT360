/**
 * AI assistant API (2026-12-11). Source of truth: backend/app/modules/ai_assistant/routes.py.
 * Present only while the "ai-assistant" module is enabled (GET /api/v1/modules). The Anthropic key never
 * reaches the browser: every call goes through the backend.
 *
 *   GET  /api/v1/ai/status
 *   POST /api/v1/ai/findings/{id}/explain
 *   POST /api/v1/ai/findings/{id}/remediation
 *   POST /api/v1/ai/findings/summary        { project_id | null }
 *   POST /api/v1/ai/executive-summary       { project_id | null }
 *   POST /api/v1/ai/attack-paths            { project_id | null }
 */
import { request } from "./api.ts";
import type { AiAnswer, AiStatus } from "../utils/ai.ts";

// A model answer can take tens of seconds. The backend gives up after ANTHROPIC_TIMEOUT_SECONDS (default 75 s) per
// attempt with up to ANTHROPIC_MAX_RETRIES (default 1) retry, i.e. about 150 s plus backoff; the browser waits longer
// so the backend's own, more specific error (timeout, unavailable) reaches the user instead of a generic abort.
const AI_TIMEOUT_MS = 300_000;

export function getAiStatus(signal?: AbortSignal): Promise<AiStatus> {
  return request<AiStatus>("/api/v1/ai/status", { signal });
}

export function explainFinding(findingId: string, signal?: AbortSignal): Promise<AiAnswer> {
  return request<AiAnswer>(`/api/v1/ai/findings/${encodeURIComponent(findingId)}/explain`,
    { method: "POST", signal, timeoutMs: AI_TIMEOUT_MS });
}

export function remediateFinding(findingId: string, signal?: AbortSignal): Promise<AiAnswer> {
  return request<AiAnswer>(`/api/v1/ai/findings/${encodeURIComponent(findingId)}/remediation`,
    { method: "POST", signal, timeoutMs: AI_TIMEOUT_MS });
}

export function summariseFindings(projectId: string | null, signal?: AbortSignal): Promise<AiAnswer> {
  return request<AiAnswer>("/api/v1/ai/findings/summary",
    { method: "POST", body: { project_id: projectId }, signal, timeoutMs: AI_TIMEOUT_MS });
}

export function executiveSummary(projectId: string | null, signal?: AbortSignal): Promise<AiAnswer> {
  return request<AiAnswer>("/api/v1/ai/executive-summary",
    { method: "POST", body: { project_id: projectId }, signal, timeoutMs: AI_TIMEOUT_MS });
}

export function attackPathAnalysis(projectId: string | null, signal?: AbortSignal): Promise<AiAnswer> {
  return request<AiAnswer>("/api/v1/ai/attack-paths",
    { method: "POST", body: { project_id: projectId }, signal, timeoutMs: AI_TIMEOUT_MS });
}
