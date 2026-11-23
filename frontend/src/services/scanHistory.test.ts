import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; body: unknown };
const calls: Recorded[] = [];
let next: () => Response = () => new Response("[]", { status: 200 });
const realFetch = globalThis.fetch;
globalThis.fetch = realFetch;
const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", body: typeof init?.body === "string" ? JSON.parse(init.body) : init?.body });
  return next();
};
const { ApiError, tokenStore } = await import("./api.ts");
const jobs = await import("./scanJobs.ts");
const B = "http://127.0.0.1:8000/api/v1";
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("tok"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("scan history service", () => {
  it("sends server filters (repeated status) and reads the total header", async () => {
    next = () => json([{ id: "j1" }, { id: "j2" }], 200, { "X-Total-Count": "57" });
    const page = await jobs.searchProjectScanJobs("p 1", { status: ["failed", "queued"], asset_id: "a1", module: "web", scanner: "zap-baseline",
      requested_by_id: "u1", queued_from: "2026-11-01", queued_to: "2026-11-10", order: "asc", limit: 25, offset: 50 });
    assert.equal(calls[0].url, `${B}/projects/p%201/scan-jobs?status=failed&status=queued&asset_id=a1&module=web&scanner=zap-baseline&requested_by_id=u1&queued_from=2026-11-01&queued_to=2026-11-10&order=asc&limit=25&offset=50`);
    assert.equal(page.total, 57);
    assert.deepEqual(page.items.map((j) => j.id), ["j1", "j2"]);
  });
  it("falls back to the page length when the header is missing", async () => {
    next = () => json([{ id: "j1" }]);
    assert.equal((await jobs.searchProjectScanJobs("p1")).total, 1);
  });
  it("keeps the Day 20 list call unchanged", async () => {
    next = () => json([]);
    await jobs.listProjectScanJobs("p1", { status: "queued", limit: 200, offset: 0 });
    assert.equal(calls[0].url, `${B}/projects/p1/scan-jobs?status=queued&limit=200&offset=0`);
  });
});

describe("rerun and comparison service", () => {
  it("reruns with POST and returns the new job", async () => {
    next = () => json({ id: "new", status: "queued" }, 201);
    const created = await jobs.rerunScanJob("old/1");
    assert.equal(calls[0].url, `${B}/scan-jobs/old%2F1/rerun`);
    assert.equal(calls[0].method, "POST");
    assert.equal(created.id, "new");
  });
  it("surfaces rerun refusals as ApiError with the reason", async () => {
    next = () => json({ detail: "Scan not authorized (expired): authorization expired" }, 409);
    await assert.rejects(jobs.rerunScanJob("j1"), (e: unknown) => e instanceof ApiError && e.status === 409 && /expired/.test(e.detail ?? ""));
  });
  it("requests a comparison with baseline, category and paging", async () => {
    next = () => json({ counts: { new: 1 }, items: [], total: 0 });
    await jobs.compareScanJobs("p1", "t1", "b1", { category: "no_longer_observed", limit: 50, offset: 0 });
    assert.equal(calls[0].url, `${B}/projects/p1/scan-jobs/t1/comparison?baseline_job_id=b1&category=no_longer_observed&limit=50&offset=0`);
  });
  it("reports incompatible comparisons and hidden jobs as errors", async () => {
    next = () => json({ detail: "These scans cannot be compared: the jobs assessed different assets" }, 409);
    await assert.rejects(jobs.compareScanJobs("p1", "t1", "b1"), (e: unknown) => e instanceof ApiError && e.status === 409);
    next = () => json({ detail: "Scan job not found" }, 404);
    await assert.rejects(jobs.compareScanJobs("p1", "t1", "b1"), (e: unknown) => e instanceof ApiError && e.status === 404);
  });
});
