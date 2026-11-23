import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { WorkerStatus } from "../services/workers.ts";
import {
  WORKER_MESSAGES, WORKER_POLL_MAX_MS, WORKER_POLL_MS, createWorkerStatusPoller, nextPollDelay, workerBanner,
} from "./workerStatus.ts";

const status = (over: Partial<WorkerStatus>): WorkerStatus => ({
  status: "operational", any_healthy: true, healthy_workers: 1, starting_workers: 0, shutting_down_workers: 0,
  stale_workers: 0, any_stale: false, last_heartbeat_at: "2026-11-16T10:00:00Z", stale_after_seconds: 90,
  checked_at: "2026-11-16T10:00:05Z", message: "", workers: null, ...over,
});

describe("worker banner", () => {
  it("is quiet when a worker is healthy", () => {
    assert.deepEqual(workerBanner({ kind: "ready", data: status({}) }),
      { tone: "ok", message: "Background worker operational.", prominent: false });
  });
  it("warns prominently when no worker is available", () => {
    const b = workerBanner({ kind: "ready", data: status({ status: "unavailable", any_healthy: false, healthy_workers: 0 }) });
    assert.equal(b?.message, "No background worker is currently available. New assessments may remain queued.");
    assert.equal(b?.prominent, true);
    assert.equal(b?.tone, "warning");
  });
  it("flags a stale heartbeat as interrupted execution risk", () => {
    const b = workerBanner({ kind: "ready", data: status({ status: "stale", any_healthy: false, any_stale: true }) });
    assert.equal(b?.message, "Worker heartbeat is stale. Background job execution may be interrupted.");
    assert.equal(b?.tone, "danger");
  });
  it("shows nothing while loading and never invents health on errors", () => {
    assert.equal(workerBanner({ kind: "loading" }), null);
    assert.deepEqual(workerBanner({ kind: "error" }), { tone: "muted", message: WORKER_MESSAGES.unknown, prominent: false });
  });
  it("never claims that a job is executing", () => {
    for (const m of Object.values(WORKER_MESSAGES)) assert.doesNotMatch(m, /\b(running|executing|in progress)\b/i);
  });
});

describe("polling policy", () => {
  it("polls once a minute, backs off on errors up to five minutes, and pauses when hidden", () => {
    assert.equal(nextPollDelay(0, false), WORKER_POLL_MS);
    assert.equal(nextPollDelay(1, false), 120_000);
    assert.equal(nextPollDelay(2, false), 240_000);
    assert.equal(nextPollDelay(9, false), WORKER_POLL_MAX_MS);
    assert.equal(nextPollDelay(0, true), null);
    assert.ok(WORKER_POLL_MS >= 30_000, "the shell must not poll aggressively");
  });

  type Timer = { fn: () => void; ms: number; cleared: boolean };
  let timers: Timer[];
  let hidden: boolean;
  let fetches: number;
  let respond: () => Promise<WorkerStatus>;
  const updates: string[] = [];
  const flush = () => new Promise((r) => setImmediate(r));
  const makePoller = () => createWorkerStatusPoller({
    fetchStatus: () => { fetches += 1; return respond(); },
    onUpdate: (v) => updates.push(v.kind === "ready" ? v.data.status : v.kind),
    setTimer: (fn, ms) => { const t: Timer = { fn: () => {}, ms, cleared: false }; t.fn = () => { t.cleared = true; fn(); }; timers.push(t); return t; },
    clearTimer: (h) => { (h as Timer).cleared = true; },
    isHidden: () => hidden,
  });
  const pending = () => timers.filter((t) => !t.cleared);
  beforeEach(() => { timers = []; hidden = false; fetches = 0; updates.length = 0; respond = async () => status({}); });

  it("fetches immediately, then schedules exactly one next check", async () => {
    const p = makePoller();
    p.start(); await flush();
    assert.equal(fetches, 1);
    assert.deepEqual(updates, ["operational"]);
    assert.deepEqual(pending().map((t) => t.ms), [WORKER_POLL_MS]);
    pending()[0].fn(); await flush();
    assert.equal(fetches, 2);
    assert.equal(pending().length, 1);
    p.stop();
    assert.equal(pending().length, 0);
  });

  it("backs off after failures and recovers after a success", async () => {
    respond = async () => { throw new Error("network"); };
    const p = makePoller();
    p.start(); await flush();
    assert.deepEqual(updates, ["error"]);
    assert.equal(pending()[0].ms, 120_000);
    respond = async () => status({ status: "unavailable" });
    pending()[0].fn(); await flush();
    assert.deepEqual(updates, ["error", "unavailable"]);
    assert.equal(pending()[0].ms, WORKER_POLL_MS);
    p.stop();
  });

  it("does not poll while the tab is hidden and checks again on return", async () => {
    const p = makePoller();
    p.start(); await flush();
    hidden = true; p.pause();
    assert.equal(pending().length, 0);
    hidden = false; p.refresh(); await flush();
    assert.equal(fetches, 2);
    assert.equal(pending().length, 1);
    p.stop();
  });

  it("never stacks requests or timers on repeated refreshes", async () => {
    let release: (s: WorkerStatus) => void = () => {};
    respond = () => new Promise((r) => { release = r; });
    const p = makePoller();
    p.start(); p.refresh(); p.refresh();
    assert.equal(fetches, 1);                 // one in flight
    release(status({})); await flush();
    assert.equal(pending().length, 1);
    p.stop();
  });
});

describe("shell wiring", () => {
  const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
  const layout = strip(readFileSync(new URL("../components/layout/DashboardLayout.tsx", import.meta.url), "utf8"));
  const hook = strip(readFileSync(new URL("../hooks/useWorkerStatus.ts", import.meta.url), "utf8"));
  const drawer = readFileSync(new URL("../components/scans/JobDetailDrawer.tsx", import.meta.url), "utf8");
  it("renders the worker banner on every signed-in page", () => {
    assert.match(layout, /<WorkerStatusBanner view=\{worker\.view\} onRefresh=\{worker\.refresh\} \/>/);
  });
  it("uses the paced poller with visibility handling, not a tight interval", () => {
    assert.match(hook, /createWorkerStatusPoller\(/);
    assert.match(hook, /visibilitychange/);
    assert.doesNotMatch(hook, /setInterval/);
  });
  it("does not describe a queued job as executing", () => {
    assert.match(drawer, /Queued, not executing\./);
    assert.doesNotMatch(drawer, /a worker will claim it/);
  });
});

// --------------------------------------------------------------------------
// Service call
// --------------------------------------------------------------------------
const realFetch = globalThis.fetch;
const { tokenStore } = await import("../services/api.ts");
const svc = await import("../services/workers.ts");

describe("worker status service", () => {
  const urls: string[] = [];
  beforeEach(() => {
    urls.length = 0; tokenStore.set("tok");
    globalThis.fetch = async (input) => {
      urls.push(String(input));
      return new Response(JSON.stringify(status({})), { status: 200, headers: { "Content-Type": "application/json" } });
    };
  });
  afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });
  it("calls the authenticated status endpoint", async () => {
    const s = await svc.getWorkerStatus();
    assert.equal(s.status, "operational");
    assert.equal(urls[0], "http://127.0.0.1:8000/api/v1/workers/status");
  });
});
