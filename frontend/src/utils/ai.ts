/**
 * AI assistant helpers (2026-12-11). Pure, so they are unit-tested in ai.test.ts.
 *
 * The backend returns AI failures as `detail: { code, message }` (backend/app/modules/ai_assistant/gateway.py);
 * our own guards answer 401/403/404/422/429 as elsewhere in the API. Every failure is mapped to one of a few
 * user-facing kinds so the panels show a consistent, honest state. AI output is always rendered as text.
 */
import { ApiError } from "../services/api.ts";

export type AiFeature = "explain" | "remediation" | "finding_summary" | "executive_summary" | "attack_path";

export interface AiAnswer {
  feature: AiFeature;
  content: string;
  ai_generated: boolean;
  empty: boolean;
  disclaimer: string;
  model: string | null;
  generated_at: string;
  truncated: boolean;
  unverified_identifiers: string[];
  scope: { finding_id: string | null; project_id: string | null; findings_total: number | null; findings_sent: number | null };
  usage: { input_tokens: number | null; output_tokens: number | null } | null;
}

export interface AiStatus {
  enabled: boolean;
  configured: boolean;
  model: string | null;
  reason: string | null;
}

export type AiErrorKind =
  | "not_configured" | "unavailable" | "rate_limited" | "auth" | "forbidden" | "not_found" | "invalid" | "timeout" | "error";

export interface AiErrorView {
  kind: AiErrorKind;
  title: string;
  message: string;
  /** Retrying the same request may succeed. */
  retryable: boolean;
}

const UNAVAILABLE_CODES = new Set(["ai_unavailable", "ai_unreachable", "ai_upstream_error", "ai_bad_request",
  "ai_empty_response", "ai_malformed_response", "ai_refused", "ai_model_unavailable", "ai_permission_denied",
  "ai_billing"]);

function backendCode(error: ApiError): { code: string | null; message: string | null } {
  const raw = error.raw;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const r = raw as { code?: unknown; message?: unknown };
    return { code: typeof r.code === "string" ? r.code : null, message: typeof r.message === "string" ? r.message : null };
  }
  return { code: null, message: null };
}

export function describeAiError(error: unknown): AiErrorView {
  if (!(error instanceof ApiError)) {
    return { kind: "error", title: "AI request failed", message: "An unexpected error occurred.", retryable: true };
  }
  const { code, message } = backendCode(error);
  const text = message ?? error.detail ?? error.message;
  if (code === "ai_not_configured") {
    return { kind: "not_configured", title: "AI assistant not configured", message: text, retryable: false };
  }
  if (code === "ai_auth_failed") {
    return { kind: "auth", title: "AI service rejected the server key", message: text, retryable: false };
  }
  if (code === "ai_upstream_rate_limited" || error.status === 429) {
    return { kind: "rate_limited", title: "Too many AI requests",
             message: code ? text : "You have reached the AI request limit. Wait a few minutes and try again.", retryable: true };
  }
  if (code === "ai_timeout" || error.status === 504 || (error.status === null && /timed out/i.test(error.message))) {
    return { kind: "timeout", title: "AI service did not answer in time", message: code ? text : "The request timed out. Try again.", retryable: true };
  }
  if (code === "ai_input_too_large" || error.status === 422) {
    return { kind: "invalid", title: "Request could not be processed", message: text, retryable: false };
  }
  if (code && UNAVAILABLE_CODES.has(code)) {
    const retryable = !["ai_model_unavailable", "ai_permission_denied", "ai_billing", "ai_refused"].includes(code);
    return { kind: "unavailable", title: "AI service unavailable", message: text, retryable };
  }
  if (error.status === 401) {
    return { kind: "auth", title: "Session expired", message: "Sign in again to use the AI assistant.", retryable: false };
  }
  if (error.status === 403) {
    return { kind: "forbidden", title: "Not permitted", message: "Analysts and organisation admins can use the AI assistant.", retryable: false };
  }
  if (error.status === 404) {
    return { kind: "not_found", title: "Not found", message: "The item no longer exists or is not visible to you.", retryable: false };
  }
  if (error.status === null) {
    return { kind: "unavailable", title: "Backend unreachable", message: error.message, retryable: true };
  }
  return { kind: "error", title: "AI request failed", message: text, retryable: true };
}

/** Mirrors the backend guard (require_analyst_or_admin); viewers and platform super admins cannot use it. */
export const canUseAi = (role: string | null | undefined): boolean => role === "admin" || role === "analyst";

export const FEATURE_LABEL: Record<AiFeature, string> = {
  explain: "AI explanation",
  remediation: "AI remediation guidance",
  finding_summary: "AI findings summary",
  executive_summary: "AI executive summary",
  attack_path: "AI attack-path analysis",
};

/** One-line provenance shown with every answer. */
/** The answer as a Markdown file an analyst can attach to a report draft. Plain text in, plain text out. */
export function answerAsMarkdown(answer: AiAnswer, heading: string, context: string[] = []): string {
  const lines = [`# ${heading}`, "", `> ${answer.disclaimer}`, "", `- ${provenance(answer)}`, `- Generated at: ${answer.generated_at}`];
  for (const line of context) if (line) lines.push(`- ${line}`);
  if (answer.truncated) lines.push("- The answer reached its length limit and is incomplete.");
  if (answer.unverified_identifiers.length > 0) {
    lines.push(`- Not found in the recorded data, verify before use: ${answer.unverified_identifiers.join(", ")}`);
  }
  return [...lines, "", answer.content.trim(), ""].join("\n");
}

export function provenance(answer: AiAnswer): string {
  if (!answer.ai_generated) return "Generated by the platform without AI: nothing to analyse.";
  const parts = [`Generated by ${answer.model ?? "an AI model"}`];
  const total = answer.scope.findings_total;
  const sent = answer.scope.findings_sent;
  if (answer.feature !== "explain" && answer.feature !== "remediation") {
    if (total !== null && sent !== null) parts.push(`from ${total} recorded finding(s), ${sent} listed in detail`);
  }
  return parts.join(" ");
}
