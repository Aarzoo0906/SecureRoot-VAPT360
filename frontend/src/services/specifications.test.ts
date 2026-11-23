import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown; contentType: string | undefined };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: [] };
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  const headers = (init?.headers as Record<string, string>) ?? {};
  calls.push({ url: String(input), method: init?.method ?? "GET", headers, body: typeof init?.body === "string" ? JSON.parse(init.body) : init?.body, contentType: headers["Content-Type"] });
  const { status, body } = nextResponse;
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};
const { ApiError, tokenStore } = await import("./api.ts");
const specs = await import("./specifications.ts");
const B = "http://127.0.0.1:8000/api/v1";
const SPEC = { id: "s1", asset_id: "a1", project_id: "p1", version: 1, source_format: "json", spec_version: "3.0.3", title: "Billing", label: null, content_sha256: "c".repeat(64), submitted_sha256: "d".repeat(64), size_bytes: 1200,
  validation_status: "valid", validation_summary: { status: "valid", error_count: 0, warning_count: 0, path_count: 1, operation_count: 2, server_count: 1, redaction_count: 0, inventory_truncated: false, servers_matching: 1, servers_mismatching: 0 },
  servers: [], path_count: 1, operation_count: 2, redaction_count: 0, created_by_id: "u1", created_at: "", superseded_at: null, archived_at: null, archived_by_id: null, archive_reason: null, is_current: true };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("tok"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("specifications service", () => {
  it("validates with a JSON text body (no multipart, no filename) and the bearer token", async () => {
    nextResponse = { status: 200, body: { valid: true } };
    await specs.validateSpecification("a1", { content: "openapi: 3.0.3", format: "yaml", label: "v1" });
    assert.equal(calls[0].url, `${B}/assets/a1/specifications/validate`);
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].contentType, "application/json");
    assert.deepEqual(calls[0].body, { content: "openapi: 3.0.3", format: "yaml", label: "v1" });
    assert.equal(calls[0].headers.Authorization, "Bearer tok");
    assert.ok(!("filename" in (calls[0].body as object)) && !("file" in (calls[0].body as object)));
  });
  it("imports with acknowledged=true and lists/gets/documents/inventory/archives", async () => {
    nextResponse = { status: 201, body: SPEC };
    const s = await specs.importSpecification("a1", { content: "{}", acknowledged: true });
    assert.equal(s.version, 1); assert.deepEqual(calls[0].body, { content: "{}", acknowledged: true });
    nextResponse = { status: 200, body: [SPEC] };
    await specs.listSpecifications("a1"); assert.equal(calls[1].url, `${B}/assets/a1/specifications`);
    await specs.listSpecifications("a1", true); assert.equal(calls[2].url, `${B}/assets/a1/specifications?include_archived=true`);
    nextResponse = { status: 200, body: SPEC };
    await specs.getSpecification("s1"); assert.equal(calls[3].url, `${B}/specifications/s1`);
    nextResponse = { status: 200, body: { id: "s1", version: 1, content_sha256: "c".repeat(64), redaction_count: 0, document: { openapi: "3.0.3" } } };
    await specs.getSpecificationDocument("s1"); assert.equal(calls[4].url, `${B}/specifications/s1/document`);
    nextResponse = { status: 200, body: { items: [], total: 0, limit: 25, offset: 25 } };
    await specs.getSpecificationInventory("s1", { limit: 25, offset: 25 }); assert.equal(calls[5].url, `${B}/specifications/s1/inventory?limit=25&offset=25`);
    nextResponse = { status: 200, body: { ...SPEC, archived_at: "2026-11-12T10:00:00Z", is_current: false } };
    await specs.archiveSpecification("s1", "superseded by contract");
    assert.equal(calls[6].url, `${B}/specifications/s1/archive`); assert.deepEqual(calls[6].body, { reason: "superseded by contract" });
  });
  it("exposes structured 422 validation errors as fieldErrors keyed by JSON pointer", async () => {
    nextResponse = { status: 422, body: { detail: { detail: "Specification failed validation with 2 error(s)", errors: [{ path: "/openapi", message: "openapi must be a version string matching 3.0.x or 3.1.x" }, { path: "/paths/~1x/get/responses", message: "responses object is required" }] } } };
    await assert.rejects(specs.importSpecification("a1", { content: "{}", acknowledged: true }), (e: unknown) =>
      e instanceof ApiError && e.status === 422 && e.detail === "Specification failed validation with 2 error(s)"
      && e.fieldErrors["/openapi"].startsWith("openapi must") && e.fieldErrors["/paths/~1x/get/responses"] === "responses object is required");
  });
  it("propagates 403 (viewer / archive by analyst) and 409 (identical document)", async () => {
    nextResponse = { status: 403, body: { detail: "Admin role required" } };
    await assert.rejects(specs.archiveSpecification("s1", "x"), (e: unknown) => e instanceof ApiError && e.status === 403);
    nextResponse = { status: 409, body: { detail: "This document is already the current specification (version 1)" } };
    await assert.rejects(specs.importSpecification("a1", { content: "{}", acknowledged: true }), (e: unknown) => e instanceof ApiError && e.status === 409 && /already the current/.test(e.detail ?? ""));
  });
  it("never calls a spec_url or any non-platform origin", async () => {
    nextResponse = { status: 200, body: [SPEC] };
    await specs.listSpecifications("a1");
    assert.ok(calls.every((c) => c.url.startsWith(B)));
  });
});
