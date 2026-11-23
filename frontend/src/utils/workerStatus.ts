/**
 * Worker status presentation and polling policy (operational readiness).
 *
 * Polling is deliberately cheap: one request per minute while the tab is
 * visible, none while it is hidden (a fresh check on return), and an
 * exponential back-off up to five minutes while the API keeps failing.
 * The scheduler is injected so the policy is testable without a browser.
 */
import type { WorkerStatus } from "../services/workers.ts";

export const WORKER_POLL_MS = 60_000;
export const WORKER_POLL_MAX_MS = 300_000;

export const WORKER_MESSAGES = {
  operational: "Background worker operational.",
  unavailable: "No background worker is currently available. New assessments may remain queued.",
  stale: "Worker heartbeat is stale. Background job execution may be interrupted.",
  unknown: "Background worker status could not be checked.",
} as const;

export type BannerTone = "ok" | "warning" | "danger" | "muted";
export interface WorkerBanner { tone: BannerTone; message: string; prominent: boolean }

export type WorkerStatusView =
  | { kind: "loading" }
  | { kind: "ready"; data: WorkerStatus }
  | { kind: "error" };

/** What the shell shows. Never says a job is executing; only whether a worker is there to run it. */
export function workerBanner(view: WorkerStatusView): WorkerBanner | null {
  if (view.kind === "loading") return null;
  if (view.kind === "error") return { tone: "muted", message: WORKER_MESSAGES.unknown, prominent: false };
  switch (view.data.status) {
    case "operational": return { tone: "ok", message: WORKER_MESSAGES.operational, prominent: false };
    case "stale": return { tone: "danger", message: WORKER_MESSAGES.stale, prominent: true };
    default: return { tone: "warning", message: WORKER_MESSAGES.unavailable, prominent: true };
  }
}

/** Delay before the next poll; null means "do not schedule" (tab hidden). */
export function nextPollDelay(consecutiveErrors: number, hidden: boolean): number | null {
  if (hidden) return null;
  if (consecutiveErrors <= 0) return WORKER_POLL_MS;
  return Math.min(WORKER_POLL_MS * 2 ** consecutiveErrors, WORKER_POLL_MAX_MS);
}

export interface PollerDeps {
  fetchStatus: (signal: AbortSignal) => Promise<WorkerStatus>;
  onUpdate: (view: WorkerStatusView) => void;
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (handle: unknown) => void;
  isHidden: () => boolean;
}

/** At most one request in flight and one timer pending; checks never stack. */
export function createWorkerStatusPoller(deps: PollerDeps) {
  let timer: unknown = null;
  let errors = 0;
  let stopped = false;
  let inFlight: AbortController | null = null;

  const clear = () => {
    if (timer !== null) { deps.clearTimer(timer); timer = null; }
  };

  const schedule = () => {
    if (stopped) return;
    clear();
    const delay = nextPollDelay(errors, deps.isHidden());
    if (delay !== null) timer = deps.setTimer(() => { timer = null; void poll(); }, delay);
  };

  const poll = async () => {
    if (stopped || inFlight) return;
    inFlight = new AbortController();
    try {
      const data = await deps.fetchStatus(inFlight.signal);
      errors = 0;
      if (!stopped) deps.onUpdate({ kind: "ready", data });
    } catch {
      errors += 1;
      if (!stopped) deps.onUpdate({ kind: "error" });
    } finally {
      inFlight = null;
      schedule();
    }
  };

  return {
    start: () => { stopped = false; void poll(); },
    /** Tab visible again, or the user asked: check now. */
    refresh: () => { clear(); void poll(); },
    /** Tab hidden: drop the pending timer; the next refresh restarts polling. */
    pause: () => clear(),
    stop: () => { stopped = true; inFlight?.abort(); clear(); },
    get errors() { return errors; },
  };
}
