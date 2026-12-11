/**
 * Container image list service (D-08, 2026-12-07): `fetch` is replaced with a recorder (the sbomInventory.test.ts
 * pattern), so the real authenticated client runs and every query parameter is asserted without a server.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

const calls: string[] = [];
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input) => {
  calls.push(String(input));
  return new Response(JSON.stringify({ items: [], total: 0, limit: 50, offset: 0, feature: { enabled: true, operator_registries: true } }),
                      { status: 200, headers: { "Content-Type": "application/json" } });
};

const { tokenStore } = await import("./api.ts");
const container = await import("./container.ts");

const PROJECT = "44444444-0000-4000-8000-000000000001";
const query = (i = 0) => Object.fromEntries(new URL(calls[i]).searchParams);

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("container image list (D-08)", () => {
  it("asks for the first page by name by default", async () => {
    await container.listImages(PROJECT);
    assert.deepEqual(query(), { project_id: PROJECT, sort: "name", order: "asc", limit: "50", offset: "0" });
  });

  it("sends search, filters, sort and page under the backend names; blank values are not sent", async () => {
    await container.listImages(PROJECT, { q: "  debian ", scanState: "scanned", criticality: "high", sort: "open_findings",
                                          order: "desc", limit: 100, offset: 200 });
    assert.deepEqual(query(), { project_id: PROJECT, q: "debian", scan_state: "scanned", criticality: "high", sort: "open_findings",
                                order: "desc", limit: "100", offset: "200" });
    await container.listImages(PROJECT, { q: "   ", scanState: "", criticality: "" });
    assert.deepEqual(query(1), { project_id: PROJECT, sort: "name", order: "asc", limit: "50", offset: "0" });
  });

  it("refuses invalid values before any request", async () => {
    for (const params of [{ limit: 101 }, { limit: 0 }, { offset: -1 }, { sort: "random" }, { scanState: "maybe" },
                          { criticality: "extreme" }, { q: "x".repeat(201) }] as const) {
      await assert.rejects(container.listImages(PROJECT, params as never), JSON.stringify(params));
    }
    await assert.rejects(container.listImages("not-a-uuid"));
    assert.equal(calls.length, 0);
  });
});
