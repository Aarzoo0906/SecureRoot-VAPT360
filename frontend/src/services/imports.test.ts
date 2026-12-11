/**
 * Greenbone report import (defect fix 2026-12-10): the upload must go to the
 * versioned API path the backend serves (/api/v1/projects/{p}/assets/{a}/imports/greenbone).
 * Before the fix the client posted to /projects/... and always received 404.
 * `fetch` is replaced with a recorder (the sbom.test.ts pattern).
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 201, body: {} };
const realFetch = globalThis.fetch;

const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {}, body: init?.body });
  return new Response(JSON.stringify(nextResponse.body ?? {}), { status: nextResponse.status, headers: { "Content-Type": "application/json" } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const imports = await import("./imports.ts");

const PROJECT = "44444444-0000-4000-8000-000000000001";
const ASSET = "55555555-0000-4000-8000-000000000001";

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("Greenbone report import", () => {
  it("posts the raw XML to the versioned import endpoint, authenticated", async () => {
    nextResponse = { status: 201, body: { scan_job: { id: "j" }, summary: { hosts: 1 } } };
    const file = new Blob(["<report/>"], { type: "application/xml" });
    const result = await imports.importGreenboneReport(PROJECT, ASSET, file);
    const u = new URL(calls[0].url);
    assert.equal(`${u.origin}${u.pathname}`,
      `http://127.0.0.1:8000/api/v1/projects/${PROJECT}/assets/${ASSET}/imports/greenbone`);
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
    assert.equal(calls[0].headers["Content-Type"], imports.GREENBONE_CONTENT_TYPE);
    assert.equal(calls[0].body, file);
    assert.deepEqual(result.summary, { hosts: 1 });
  });

  it("encodes path segments and always uses the /api/v1 prefix", () => {
    assert.equal(imports.greenboneImportPath("a/b", "c d"), "/api/v1/projects/a%2Fb/assets/c%20d/imports/greenbone");
  });

  it("surfaces backend validation errors as ApiError", async () => {
    nextResponse = { status: 422, body: { detail: "The file is not a Greenbone XML report" } };
    await assert.rejects(imports.importGreenboneReport(PROJECT, ASSET, new Blob(["x"])),
      (e: unknown) => e instanceof ApiError && e.status === 422);
  });
});
