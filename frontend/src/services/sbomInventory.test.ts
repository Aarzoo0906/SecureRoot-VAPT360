/**
 * SBOM inventory service (checkpoint 5C.2): `fetch` is replaced with a recorder
 * (the sbom.test.ts / platform.test.ts pattern), so the real authenticated
 * client runs and every URL, query, method and header is asserted without a server.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string> };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: {} };
const realFetch = globalThis.fetch;

const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {} });
  return new Response(JSON.stringify(nextResponse.body ?? {}), { status: nextResponse.status, headers: { "Content-Type": "application/json" } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const inv = await import("./sbomInventory.ts");

const ORIGIN = "http://127.0.0.1:8000";
const BASE = "/api/v1/sbom/components";
const PROJECT = "44444444-0000-4000-8000-000000000001";
const ASSET = "55555555-0000-4000-8000-000000000001";
const DOC = "aaaaaaaa-0000-4000-8000-000000000001";
const KEY = "0123456789abcdef".repeat(4);
const PAGE = { items: [], total: 0, limit: 50, offset: 0 };

beforeEach(() => { calls.length = 0; nextResponse = { status: 200, body: PAGE }; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

const url = (i = 0) => new URL(calls[i].url);
const query = (i = 0) => Object.fromEntries(url(i).searchParams);

describe("inventory list", () => {
  it("sends every filter under its backend name, authenticated, read-only", async () => {
    await inv.listSbomInventory({ projectId: PROJECT, q: "lodash", componentType: "library", assetId: ASSET, documentId: DOC,
                                  sort: "documents", order: "asc", limit: 100, offset: 200 });
    assert.equal(`${url().origin}${url().pathname}`, `${ORIGIN}${BASE}`);
    assert.deepEqual(query(), { project_id: PROJECT, q: "lodash", component_type: "library", asset_id: ASSET, document_id: DOC,
                                sort: "documents", order: "asc", limit: "100", offset: "200" });
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
    assert.doesNotMatch(calls[0].url, /organi[sz]ation/i);
  });

  it("omits empty optional filters and the default order; always sends project, limit and offset", async () => {
    await inv.listSbomInventory({ projectId: PROJECT });
    assert.deepEqual(query(), { project_id: PROJECT, limit: "50", offset: "0" });
    await inv.listSbomInventory({ projectId: PROJECT, q: "   ", componentType: "", assetId: null, documentId: undefined, sort: null, order: null });
    assert.deepEqual(query(1), { project_id: PROJECT, limit: "50", offset: "0" });
  });

  it("asks for file entries only when told to (D-09)", async () => {
    await inv.listSbomInventory({ projectId: PROJECT, includeFiles: true });
    assert.equal(url().searchParams.get("include_files"), "true");
    await inv.listSbomInventory({ projectId: PROJECT, includeFiles: false });
    assert.equal(url(1).searchParams.has("include_files"), false);        // the backend default: packages only
  });

  it("trims the search and keeps special characters literal in the query string", async () => {
    await inv.listSbomInventory({ projectId: PROJECT, q: "  100%_done\\x & y=z  " });
    assert.equal(url().searchParams.get("q"), "100%_done\\x & y=z");
    assert.match(calls[0].url, /q=100%25_done%5Cx\+%26\+y%3Dz/);
  });

  it("returns the page as the backend sent it", async () => {
    const item = { identity_key: KEY, name: "lodash", group_name: null, version: "4.17.21", component_type: "library",
                   purl: "pkg:npm/lodash@4.17.21", document_count: 3, occurrence_count: 4, licenses: [{ kind: "id", value: "MIT" }],
                   licenses_truncated: false, first_seen_at: "2026-11-01T10:00:00Z", last_seen_at: "2026-11-02T10:00:00Z" };
    nextResponse = { status: 200, body: { items: [item], total: 1, limit: 50, offset: 0 } };
    const page = await inv.listSbomInventory({ projectId: PROJECT });
    assert.deepEqual(page, { items: [item], total: 1, limit: 50, offset: 0 });
  });
});

describe("component detail and relationships", () => {
  it("detail uses the identity key path with the project and the occurrence page", async () => {
    nextResponse = { status: 200, body: {} };
    await inv.getSbomInventoryComponent(KEY, { projectId: PROJECT, limit: 25, offset: 75 });
    assert.equal(url().pathname, `${BASE}/${KEY}`);
    assert.deepEqual(query(), { project_id: PROJECT, limit: "25", offset: "75" });
    await inv.getSbomInventoryComponent(KEY, { projectId: PROJECT });
    assert.deepEqual(query(1), { project_id: PROJECT, limit: "50", offset: "0" });
  });

  it("relationships default to dependencies and send dependents when asked", async () => {
    nextResponse = { status: 200, body: { direction: "dependencies", ...PAGE } };
    await inv.listSbomComponentRelationships(KEY, { projectId: PROJECT });
    await inv.listSbomComponentRelationships(KEY, { projectId: PROJECT, direction: "dependents", limit: 200, offset: 400 });
    assert.equal(url(0).pathname, `${BASE}/${KEY}/relationships`);
    assert.deepEqual(query(0), { project_id: PROJECT, direction: "dependencies", limit: "50", offset: "0" });
    assert.deepEqual(query(1), { project_id: PROJECT, direction: "dependents", limit: "200", offset: "400" });
  });
});

describe("inputs are refused before any request", () => {
  const refused = async (call: () => Promise<unknown>, message: RegExp) => {
    await assert.rejects(call, (error: unknown) => error instanceof inv.InventoryInputError && message.test((error as Error).message));
  };

  it("identity keys: only 64 lowercase hex characters reach the path", async () => {
    for (const bad of ["", KEY.toUpperCase(), KEY.slice(1), `${KEY}0`, `${KEY.slice(0, 62)}/x`, "../../admin", `${KEY.slice(0, 63)}g`]) {
      await refused(() => inv.getSbomInventoryComponent(bad, { projectId: PROJECT }), /identity key/);
      await refused(() => inv.listSbomComponentRelationships(bad, { projectId: PROJECT }), /identity key/);
    }
    assert.equal(calls.length, 0);
  });

  it("project, asset and document ids must be UUIDs", async () => {
    await refused(() => inv.listSbomInventory({ projectId: "not-a-uuid" }), /project/);
    await refused(() => inv.listSbomInventory({ projectId: PROJECT, assetId: "1" }), /asset/);
    await refused(() => inv.listSbomInventory({ projectId: PROJECT, documentId: "x'; DROP" }), /document/);
    await refused(() => inv.getSbomInventoryComponent(KEY, { projectId: "" }), /project/);
    assert.equal(calls.length, 0);
  });

  it("search length, component type, limit, offset and direction follow the backend's rules", async () => {
    await refused(() => inv.listSbomInventory({ projectId: PROJECT, q: "x".repeat(201) }), /200 characters/);
    await refused(() => inv.listSbomInventory({ projectId: PROJECT, componentType: "Library" }), /component type/);
    for (const [limit, offset] of [[0, 0], [201, 0], [1.5, 0], [50, -1], [50, 100_001], [50, 2.5]]) {
      await refused(() => inv.listSbomInventory({ projectId: PROJECT, limit, offset }), /limit|offset/);
      await refused(() => inv.getSbomInventoryComponent(KEY, { projectId: PROJECT, limit, offset }), /limit|offset/);
    }
    await refused(() => inv.listSbomComponentRelationships(KEY, { projectId: PROJECT, direction: "both" as never }), /direction/);
    assert.equal(calls.length, 0);
    await inv.listSbomInventory({ projectId: PROJECT, q: "x".repeat(200), limit: 200, offset: 100_000 });   // the limits themselves are fine
    assert.equal(calls.length, 1);
  });
});

describe("errors keep the shared ApiError behaviour", () => {
  it("404 Component not found", async () => {
    nextResponse = { status: 404, body: { detail: "Component not found" } };
    await assert.rejects(inv.getSbomInventoryComponent(KEY, { projectId: PROJECT }),
                         (e: unknown) => e instanceof ApiError && e.status === 404 && e.message === "Component not found");
  });

  it("404 for a filter of another project, 403 for a platform operator, 422 validation", async () => {
    nextResponse = { status: 404, body: { detail: "Asset not found" } };
    await assert.rejects(inv.listSbomInventory({ projectId: PROJECT, assetId: ASSET }),
                         (e: unknown) => e instanceof ApiError && e.status === 404 && e.message === "Asset not found");
    nextResponse = { status: 403, body: { detail: "Not available for platform operators" } };
    await assert.rejects(inv.listSbomComponentRelationships(KEY, { projectId: PROJECT }), (e: unknown) => e instanceof ApiError && e.status === 403);
    nextResponse = { status: 422, body: { detail: [{ loc: ["query", "q"], msg: "too long", type: "string_too_long" }] } };
    await assert.rejects(inv.listSbomInventory({ projectId: PROJECT }), (e: unknown) => e instanceof ApiError && e.status === 422);
  });
});
