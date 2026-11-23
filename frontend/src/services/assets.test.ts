import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: [] };
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {},
    body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined });
  const { status, body } = nextResponse;
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const { ASSET_TYPES, createAsset, deleteAsset, getAsset, getAssetAuthorizationStatus, listProjectAssets, updateAsset } = await import("./assets.ts");

const PROJECT_ID = "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d";
const ASSET = { id: "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9", project_id: PROJECT_ID, name: "Shop", asset_type: "domain", target: "shop.example.com",
  description: null, attributes: {}, is_in_scope: false, created_at: "2026-11-11T10:00:00Z", updated_at: "2026-11-11T10:00:00Z" };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("assets service", () => {
  it("knows the six registrable types (no retired cloud types)", () => {
    assert.deepEqual([...ASSET_TYPES], ["domain", "ip_address", "network_range", "web_application", "api", "mobile_application"]);
  });

  it("lists a project's assets (nested path, Bearer header)", async () => {
    nextResponse = { status: 200, body: [ASSET] };
    assert.deepEqual(await listProjectAssets(PROJECT_ID, { limit: 200 }), [ASSET]);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/projects/${PROJECT_ID}/assets?limit=200`);
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
  });

  it("gets one asset", async () => {
    nextResponse = { status: 200, body: ASSET };
    assert.equal((await getAsset(ASSET.id)).target, "shop.example.com");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/assets/${ASSET.id}`);
  });

  it("creates under the project URL with type-specific attributes", async () => {
    nextResponse = { status: 201, body: ASSET };
    await createAsset(PROJECT_ID, { name: "Billing API", asset_type: "api", target: "https://api.example.com/v2", attributes: { spec_url: "https://api.example.com/openapi.json" } });
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/projects/${PROJECT_ID}/assets`);
    assert.deepEqual(calls[0].body, { name: "Billing API", asset_type: "api", target: "https://api.example.com/v2", attributes: { spec_url: "https://api.example.com/openapi.json" } });
    assert.ok(!("project_id" in (calls[0].body as object)) && !("is_in_scope" in (calls[0].body as object)));
  });

  it("updates with PATCH; attributes sent whole, description null to clear", async () => {
    nextResponse = { status: 200, body: ASSET };
    await updateAsset(ASSET.id, { description: null, attributes: {} });
    assert.equal(calls[0].method, "PATCH");
    assert.deepEqual(calls[0].body, { description: null, attributes: {} });
  });

  it("deletes with DELETE and resolves on 204", async () => {
    nextResponse = { status: 204 };
    assert.equal(await deleteAsset(ASSET.id), undefined);
    assert.equal(calls[0].method, "DELETE");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/assets/${ASSET.id}`);
  });

  it("requests the authorization status, optionally for a module", async () => {
    nextResponse = { status: 200, body: { asset_id: ASSET.id, approved: false, reason: "no_authorization", detail: "x", evaluations: [] } };
    const d = await getAssetAuthorizationStatus(ASSET.id);
    assert.equal(d.reason, "no_authorization");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/assets/${ASSET.id}/authorization-status`);
    await getAssetAuthorizationStatus(ASSET.id, "web");
    assert.equal(calls[1].url, `http://127.0.0.1:8000/api/v1/assets/${ASSET.id}/authorization-status?module=web`);
  });

  it("propagates 409, 422 (field), 404, 403 and 401", async () => {
    nextResponse = { status: 409, body: { detail: "An asset with this target already exists in this project" } };
    await assert.rejects(createAsset(PROJECT_ID, { name: "x", asset_type: "domain", target: "shop.example.com" }), (e: unknown) => e instanceof ApiError && e.status === 409);
    nextResponse = { status: 422, body: { detail: [{ loc: ["body"], msg: "Value error, domain is not a valid hostname (e.g. shop.example.com)", type: "value_error" }] } };
    await assert.rejects(createAsset(PROJECT_ID, { name: "x", asset_type: "domain", target: "bad" }), (e: unknown) => e instanceof ApiError && e.isValidation && e.message.includes("valid hostname"));
    nextResponse = { status: 404, body: { detail: "Asset not found" } };
    await assert.rejects(getAsset(ASSET.id), (e: unknown) => e instanceof ApiError && e.status === 404);
    nextResponse = { status: 403, body: { detail: "Insufficient permissions" } };
    await assert.rejects(deleteAsset(ASSET.id), (e: unknown) => e instanceof ApiError && e.status === 403);
    nextResponse = { status: 401, body: { detail: "Not authenticated" } };
    await assert.rejects(listProjectAssets(PROJECT_ID), (e: unknown) => e instanceof ApiError && e.status === 401);
    assert.equal(tokenStore.get(), null);
  });
});
