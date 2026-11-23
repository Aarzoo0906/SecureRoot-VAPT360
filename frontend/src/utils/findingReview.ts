/**
 * Finding review logic (Day 24), kept free of React so it runs under
 * `node --test`. The backend stays authoritative for every rule here; these
 * helpers give the analyst the same answer before a round trip.
 */
import { ApiError } from "../services/api.ts";
import type { ApiFindingStatus } from "../services/findings.ts";

// --------------------------------------------------------------------------
// Comments (mirror of backend finding_comment_service.normalise_body)
// --------------------------------------------------------------------------
export const MAX_COMMENT_LENGTH = 4000;
// eslint-disable-next-line no-control-regex
const FORBIDDEN_CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/;

export type CommentCheck = { ok: true; text: string } | { ok: false; message: string };

export function normaliseComment(raw: string): CommentCheck {
  const text0 = raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  if (FORBIDDEN_CONTROL.test(text0)) return { ok: false, message: "Remove control characters from the comment." };
  const text = text0.split("\n").map((line) => line.replace(/\s+$/, "")).join("\n").trim().replace(/\n{4,}/g, "\n\n\n");
  if (!text) return { ok: false, message: "Write a comment first." };
  if (text.length > MAX_COMMENT_LENGTH) {
    return { ok: false, message: `Comments are limited to ${MAX_COMMENT_LENGTH} characters (${text.length} now).` };
  }
  return { ok: true, text };
}

// --------------------------------------------------------------------------
// Unavailable vs empty
// --------------------------------------------------------------------------
export const NOT_PROVIDED = "Not provided by the scanner";
export const NONE_RECORDED = "None recorded";

/** `null`/`undefined` means the source never supplied it; an empty list or
 * empty string means it was supplied and is empty. Never invent a value. */
export function factText(value: string | number | null | undefined | readonly string[], notProvided = NOT_PROVIDED): string {
  if (value === null || value === undefined) return notProvided;
  if (Array.isArray(value)) return value.length ? value.join(", ") : NONE_RECORDED;
  const text = String(value);
  return text.trim() ? text : NONE_RECORDED;
}

export function cvssText(score: string | number | null, version: string | null, vector: string | null): string {
  if (score === null || score === undefined || score === "") return NOT_PROVIDED;
  return [String(score), version ? `(CVSS ${version})` : "(version not provided)", vector ?? ""].filter(Boolean).join(" ");
}

// --------------------------------------------------------------------------
// Status transitions (mirror of backend finding_lifecycle)
// --------------------------------------------------------------------------
export const ALLOWED: Record<ApiFindingStatus, readonly ApiFindingStatus[]> = {
  open: ["confirmed", "in_progress", "resolved", "accepted_risk", "false_positive"],
  confirmed: ["in_progress", "resolved", "accepted_risk", "false_positive"],
  in_progress: ["confirmed", "resolved", "accepted_risk", "false_positive"],
  resolved: ["open"],
  accepted_risk: ["open"],
  false_positive: ["open"],
};
export const REASON_REQUIRED: readonly ApiFindingStatus[] = ["resolved", "accepted_risk", "false_positive"];
export const MIN_REASON_LENGTH = 3;

export interface TransitionOption {
  status: ApiFindingStatus;
  reasonRequired: boolean;
  /** Closing verdicts and reopening change what reports and dashboards say. */
  needsConfirmation: boolean;
}

export function transitionOptions(current: ApiFindingStatus, canChange: boolean): TransitionOption[] {
  if (!canChange) return [];
  return ALLOWED[current].map((status) => ({
    status,
    reasonRequired: REASON_REQUIRED.includes(status),
    needsConfirmation: REASON_REQUIRED.includes(status) || status === "open",
  }));
}

export function reasonProblem(target: ApiFindingStatus, reason: string): string | null {
  const text = reason.split(/\s+/).join(" ").trim();
  if (!text) return REASON_REQUIRED.includes(target) ? "A reason is required for this status." : null;
  if (text.length < MIN_REASON_LENGTH) return `The reason must be at least ${MIN_REASON_LENGTH} characters.`;
  return null;
}

/** 409 from PATCH /status with `expected_status`: someone changed it first. */
export const isStaleConflict = (error: unknown): boolean => error instanceof ApiError && error.status === 409;

// --------------------------------------------------------------------------
// Evidence
// --------------------------------------------------------------------------
/** Occurrence metadata as stable label/value pairs (already secret-filtered
 * by the backend on write and on read). */
export function metadataRows(metadata: Record<string, string | number | boolean> | null | undefined): [string, string][] {
  if (!metadata) return [];
  return Object.keys(metadata).sort().map((key) => [key, String(metadata[key])]);
}

export const shortHash = (sha: string | null | undefined): string => (sha ? `${sha.slice(0, 12)}…${sha.slice(-6)}` : NOT_PROVIDED);
