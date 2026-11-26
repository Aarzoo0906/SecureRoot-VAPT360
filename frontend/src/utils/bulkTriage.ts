/**
 * Bulk triage on the Findings page (2026-11-23): selection, request building
 * and result handling for POST /findings/bulk-status. Pure, so it runs under
 * `node --test`. The backend re-checks every rule per finding; these helpers
 * only give the analyst the same answer before the round trip.
 */
import { MAX_BULK_FINDINGS, type ApiFindingStatus, type BulkStatusResult, type BulkStatusUpdate } from "../services/findings.ts";
import { ALLOWED, REASON_REQUIRED, reasonProblem } from "./findingReview.ts";
import { riskAcceptanceUntil } from "./riskAcceptance.ts";

export { MAX_BULK_FINDINGS };
export const MAX_BULK_REASON_LENGTH = 1000;
export const SELECTION_CAP_MESSAGE = `You can change at most ${MAX_BULK_FINDINGS} findings at once.`;

export interface SelectionChange {
  selection: string[];
  /** True when some ids were not added because of the cap. */
  capped: boolean;
}

/** Check or uncheck one row. */
export function toggleSelection(selection: readonly string[], id: string, checked: boolean, max = MAX_BULK_FINDINGS): SelectionChange {
  const has = selection.includes(id);
  if (!checked) return { selection: has ? selection.filter((s) => s !== id) : [...selection], capped: false };
  if (has) return { selection: [...selection], capped: false };
  if (selection.length >= max) return { selection: [...selection], capped: true };
  return { selection: [...selection, id], capped: false };
}

/** Select-all / clear-all for the rows on the current page; other pages' picks are kept. */
export function setPageSelection(selection: readonly string[], pageIds: readonly string[], checked: boolean, max = MAX_BULK_FINDINGS): SelectionChange {
  if (!checked) {
    const drop = new Set(pageIds);
    return { selection: selection.filter((s) => !drop.has(s)), capped: false };
  }
  const next = [...selection];
  const present = new Set(selection);
  let capped = false;
  for (const id of pageIds) {
    if (present.has(id)) continue;
    if (next.length >= max) { capped = true; break; }
    next.push(id);
    present.add(id);
  }
  return { selection: next, capped };
}

export type PageSelectionState = "none" | "some" | "all";

/** Drives the header checkbox: checked, indeterminate or clear. */
export function pageSelectionState(selection: readonly string[], pageIds: readonly string[]): PageSelectionState {
  if (pageIds.length === 0) return "none";
  const chosen = new Set(selection);
  const n = pageIds.filter((id) => chosen.has(id)).length;
  return n === 0 ? "none" : n === pageIds.length ? "all" : "some";
}

/** Closing verdicts need a reason (same list as the single-finding form). */
export const bulkReasonRequired = (status: ApiFindingStatus | ""): boolean =>
  status !== "" && REASON_REQUIRED.includes(status);

export type BulkRequestCheck = { ok: true; body: BulkStatusUpdate } | { ok: false; message: string };

/**
 * `until` (accepted_risk only, 2026-11-26): optional expiry date YYYY-MM-DD,
 * validated like the single-finding form (end of that local day, not past).
 */
export function buildBulkRequest(ids: readonly string[], status: ApiFindingStatus | "", reason: string,
                                 until = "", now: Date = new Date()): BulkRequestCheck {
  const unique = [...new Set(ids)];
  if (unique.length === 0) return { ok: false, message: "Select at least one finding." };
  if (unique.length > MAX_BULK_FINDINGS) return { ok: false, message: SELECTION_CAP_MESSAGE };
  if (!status) return { ok: false, message: "Choose a new status." };
  const problem = reasonProblem(status, reason);
  if (problem) return { ok: false, message: problem };
  const text = reason.trim();
  if (text.length > MAX_BULK_REASON_LENGTH) return { ok: false, message: `The reason is limited to ${MAX_BULK_REASON_LENGTH} characters.` };
  const expiry = status === "accepted_risk" ? riskAcceptanceUntil(until, now) : { kind: "none" as const };
  if (expiry.kind === "error") return { ok: false, message: expiry.message };
  return { ok: true, body: { finding_ids: unique, status, ...(text ? { reason: text } : {}),
                             ...(expiry.kind === "ok" ? { risk_accepted_until: expiry.iso } : {}) } };
}

/**
 * How many of the selected rows we can see cannot move to `target` from their
 * current status (the server would report them as failed). Rows already in
 * `target` are not counted: the server treats them as unchanged.
 */
export function blockedTransitions(rows: ReadonlyArray<{ status: ApiFindingStatus }>, target: ApiFindingStatus | ""): number {
  if (!target) return 0;
  return rows.filter((r) => r.status !== target && !ALLOWED[r.status].includes(target)).length;
}

export interface BulkFailure {
  id: string;
  label: string;
  error: string;
}

export interface BulkSummary {
  changed: number;
  unchanged: number;
  failed: number;
  failures: BulkFailure[];
  /** One sentence for the live region / toast. */
  text: string;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** `labels` maps ids to row titles where known; unknown ids show their short id. */
export function summariseBulkResult(result: BulkStatusResult, labels: Readonly<Record<string, string>> = {}): BulkSummary {
  const unchanged = result.results.filter((r) => r.ok && r.changed === false).length;
  const failures = result.results
    .filter((r) => !r.ok)
    .map((r) => ({ id: r.id, label: labels[r.id] ?? `Finding ${r.id.slice(0, 8)}`, error: r.error?.trim() || "Not changed (the server gave no detail)" }));
  const parts = [`${plural(result.changed, "finding")} changed`];
  if (unchanged) parts.push(`${unchanged} already had that status`);
  parts.push(`${result.failed} failed`);
  return { changed: result.changed, unchanged, failed: result.failed, failures, text: `${parts.join(", ")}.` };
}

/** After a bulk call: drop every id the server accepted; failed ids stay selected for another try. */
export function selectionAfterResult(selection: readonly string[], result: BulkStatusResult): string[] {
  const done = new Set(result.results.filter((r) => r.ok).map((r) => r.id));
  return selection.filter((id) => !done.has(id));
}
