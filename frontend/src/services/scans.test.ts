import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: [] };
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {}, body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined });
  const { status, body } = nextResponse;
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};
const { ApiError, tokenStore } = await import("./api.ts");
const profiles = await import("./scanProfiles.ts");
const jobs = await import("./scanJobs.ts");
const B = "http://127.0.0.1:8000/api/v1";
const PROJECT = "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d";
const PROFILE = { id: "p1", key: "network-discovery", name: "Network discovery", description: null, module: "network", scanner_adapter: "nmap-discovery", adapter_implemented: true, supported_asset_types: ["domain", "ip_address", "network_range"], config: { port_set: "top-100", max_duration_minutes: 60 }, is_enabled: true, created_at: "", updated_at: "" };
const JOB = { id: "j1", project_id: PROJECT, asset_id: "a1", profile_id: "p1", module: "network", scanner: "nmap-discovery", status: "queued", config: {}, requested_by_id: "u1", authorization_id: "au1", scope_approval_id: "ap1", queue_reference: null, worker_id: null, queued_at: "2026-11-12T10:00:00Z", started_at: null, finished_at: null, cancelled_at: null, cancelled_by_id: null, error_message: null, created_at: "2026-11-12T10:00:00Z", updated_at: "2026-11-12T10:00:00Z" };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("tok"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("scan profiles service", () => {
  it("lists (optionally by module, including disabled) and gets one", async () => {
    nextResponse = { status: 200, body: [PROFILE] };
    assert.deepEqual(await profiles.listScanProfiles(), [PROFILE]);
    assert.equal(calls[0].url, `${B}/scan-profiles`); assert.equal(calls[0].headers.Authorization, "Bearer tok");
    await profiles.listScanProfiles({ module: "network", include_disabled: true });
    assert.equal(calls[1].url, `${B}/scan-profiles?module=network&include_disabled=true`);
    nextResponse = { status: 200, body: PROFILE };
    assert.equal((await profiles.getScanProfile("p1")).key, "network-discovery");
    assert.equal(calls[2].url, `${B}/scan-profiles/p1`);
  });
  it("propagates 404 and 403", async () => {
    nextResponse = { status: 404, body: { detail: "Scan profile not found" } };
    await assert.rejects(profiles.getScanProfile("x"), (e: unknown) => e instanceof ApiError && e.status === 404);
    nextResponse = { status: 403, body: { detail: "Insufficient permissions" } };
    await assert.rejects(profiles.listScanProfiles(), (e: unknown) => e instanceof ApiError && e.status === 403);
  });
});

describe("scan jobs service", () => {
  it("creates under the project with asset, profile and optional overrides", async () => {
    nextResponse = { status: 201, body: JOB };
    const job = await jobs.createScanJob(PROJECT, { asset_id: "a1", profile_id: "p1" });
    assert.equal(job.status, "queued");
    assert.equal(calls[0].method, "POST"); assert.equal(calls[0].url, `${B}/projects/${PROJECT}/scan-jobs`);
    assert.deepEqual(calls[0].body, { asset_id: "a1", profile_id: "p1" });
    await jobs.createScanJob(PROJECT, { asset_id: "a1", profile_id: "p1", config_overrides: { port_set: "top-1000" } });
    assert.deepEqual(calls[1].body, { asset_id: "a1", profile_id: "p1", config_overrides: { port_set: "top-1000" } });
  });
  it("lists with status/limit/offset, gets one, cancels with optional reason", async () => {
    nextResponse = { status: 200, body: [JOB] };
    await jobs.listProjectScanJobs(PROJECT, { status: "queued", limit: 200, offset: 0 });
    assert.equal(calls[0].url, `${B}/projects/${PROJECT}/scan-jobs?status=queued&limit=200&offset=0`);
    await jobs.listProjectScanJobs(PROJECT, { status: "" });
    assert.equal(calls[1].url, `${B}/projects/${PROJECT}/scan-jobs`);
    nextResponse = { status: 200, body: JOB };
    await jobs.getScanJob("j1"); assert.equal(calls[2].url, `${B}/scan-jobs/j1`);
    await jobs.cancelScanJob("j1", { reason: "duplicate" });
    assert.equal(calls[3].method, "POST"); assert.equal(calls[3].url, `${B}/scan-jobs/j1/cancel`); assert.deepEqual(calls[3].body, { reason: "duplicate" });
    await jobs.cancelScanJob("j1"); assert.deepEqual(calls[4].body, {});
  });
  it("propagates the authorization 409, 422, 403 and 503", async () => {
    nextResponse = { status: 409, body: { detail: "Scan not authorized (asset_excluded): asset is explicitly excluded by authorization SOW-1: excluded" } };
    await assert.rejects(jobs.createScanJob(PROJECT, { asset_id: "a1", profile_id: "p1" }), (e: unknown) => e instanceof ApiError && e.status === 409 && /asset_excluded/.test(e.detail ?? ""));
    nextResponse = { status: 422, body: { detail: "Scan profile 'web-passive' (web) does not support asset type 'ip_address'" } };
    await assert.rejects(jobs.createScanJob(PROJECT, { asset_id: "a1", profile_id: "p1" }), (e: unknown) => e instanceof ApiError && e.status === 422);
    nextResponse = { status: 403, body: { detail: "Only an administrator or the requesting user can cancel this job" } };
    await assert.rejects(jobs.cancelScanJob("j1"), (e: unknown) => e instanceof ApiError && e.status === 403);
    nextResponse = { status: 503, body: { detail: "Scan job was recorded but could not be queued; it is marked failed" } };
    await assert.rejects(jobs.createScanJob(PROJECT, { asset_id: "a1", profile_id: "p1" }), (e: unknown) => e instanceof ApiError && e.status === 503);
  });
});
