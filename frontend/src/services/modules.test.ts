/**
 * Module discovery service: `fetch` is replaced with a recorder (the
 * platform.test.ts pattern), so the real `request()` runs without a server.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string> };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: { modules: [] } };
const realFetch = globalThis.fetch;

const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {} });
  const { status, body } = nextResponse;
  return new Response(JSON.stringify(body ?? {}), { status, headers: { "Content-Type": "application/json" } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const { listEnabledModules } = await import("./modules.ts");

const SBOM = { key: "sbom", name: "SBOM Management", description: "Software Bill of Materials management and ingestion", version: "1.0.0" };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("module discovery service", () => {
  it("asks GET /api/v1/modules with the session token and returns enabled modules", async () => {
    nextResponse = { status: 200, body: { modules: [SBOM] } };
    assert.deepEqual(await listEnabledModules(), [SBOM]);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "http://127.0.0.1:8000/api/v1/modules");
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
  });

  it("treats 404 (no optional module enabled, endpoint not mounted) as no modules", async () => {
    nextResponse = { status: 404, body: { detail: "Not Found" } };
    assert.deepEqual(await listEnabledModules(), []);
  });

  it("drops modules the frontend does not know", async () => {
    nextResponse = { status: 200, body: { modules: [{ key: "vex", name: "VEX", description: "d", version: "1.0.0" }, SBOM] } };
    assert.deepEqual(await listEnabledModules(), [SBOM]);
  });

  it("other failures are reported to the caller (the provider then shows no modules)", async () => {
    nextResponse = { status: 500, body: { detail: "boom" } };
    await assert.rejects(listEnabledModules(), (e: unknown) => e instanceof ApiError && e.status === 500);
  });
});
