/**
 * SBOM service (checkpoint 4A): `fetch` is replaced with a recorder (the
 * platform.test.ts pattern), so the real authenticated client runs and every
 * URL, query, method, header and body is asserted without a server.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown; headers?: Record<string, string>; raw?: BodyInit } = { status: 200, body: {} };
const realFetch = globalThis.fetch;

const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {}, body: init?.body });
  const { status, body, headers, raw } = nextResponse;
  return new Response(raw ?? JSON.stringify(body ?? {}), { status, headers: { "Content-Type": "application/json", ...headers } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const sbom = await import("./sbom.ts");

const BASE = "http://127.0.0.1:8000/api/v1/sbom/documents";
const PROJECT = "44444444-0000-4000-8000-000000000001";
const ASSET = "55555555-0000-4000-8000-000000000001";
const DOC = "aaaaaaaa-0000-4000-8000-000000000001";

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

const url = (i = 0) => new URL(calls[i].url);

describe("SBOM read endpoints", () => {
  it("lists documents of a project with filters and pagination, authenticated", async () => {
    nextResponse = { status: 200, body: { items: [], total: 0, limit: 25, offset: 50 } };
    await sbom.listSbomDocuments({ projectId: PROJECT, assetId: ASSET, importStatus: "failed", limit: 25, offset: 50 });
    const u = url();
    assert.equal(`${u.origin}${u.pathname}`, BASE);
    assert.deepEqual(Object.fromEntries(u.searchParams), { project_id: PROJECT, asset_id: ASSET, import_status: "failed", limit: "25", offset: "50" });
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
  });

  it("omits optional filters and never sends an organisation id", async () => {
    nextResponse = { status: 200, body: { items: [], total: 0, limit: 25, offset: 0 } };
    await sbom.listSbomDocuments({ projectId: PROJECT });
    assert.deepEqual([...url().searchParams.keys()].sort(), ["limit", "offset", "project_id"]);
    assert.doesNotMatch(calls[0].url, /organi[sz]ation/i);
  });

  it("detail, components and dependencies use the document id path", async () => {
    nextResponse = { status: 200, body: { items: [], total: 0, limit: 50, offset: 0 } };
    await sbom.getSbomDocument(DOC);
    await sbom.listSbomComponents(DOC, { limit: 100, offset: 200 });
    await sbom.listSbomDependencies(DOC, { resolutionStatus: "unresolved_target", limit: 50, offset: 0 });
    assert.equal(url(0).pathname, `/api/v1/sbom/documents/${DOC}`);
    assert.equal(url(1).pathname, `/api/v1/sbom/documents/${DOC}/components`);
    assert.deepEqual(Object.fromEntries(url(1).searchParams), { limit: "100", offset: "200" });
    assert.equal(url(2).pathname, `/api/v1/sbom/documents/${DOC}/dependencies`);
    assert.equal(url(2).searchParams.get("resolution_status"), "unresolved_target");
  });

  it("download is a GET of the original bytes with the server's file name", async () => {
    nextResponse = { status: 200, raw: "SPDXVersion: SPDX-2.3\n", headers: { "Content-Type": "text/spdx", "Content-Disposition": 'attachment; filename="bom.spdx"' } };
    const result = await sbom.downloadSbomDocument(DOC, "fallback.spdx");
    assert.equal(calls[0].method, "GET");
    assert.equal(url().pathname, `/api/v1/sbom/documents/${DOC}/download`);
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
    assert.equal(result.filename, "bom.spdx");
    assert.equal(await result.blob.text(), "SPDXVersion: SPDX-2.3\n");
  });

  it("download falls back to the stored name when no header is exposed", async () => {
    nextResponse = { status: 200, raw: "{}", headers: {} };
    assert.equal((await sbom.downloadSbomDocument(DOC, "acme.cdx.json")).filename, "acme.cdx.json");
  });
});

describe("SBOM upload", () => {
  const file = new File(['{"bomFormat":"CycloneDX","specVersion":"1.6"}'], "bom.json", { type: "application/json" });

  it("sends the raw file as the body (no multipart), with project, asset and file name as query parameters", async () => {
    nextResponse = { status: 201, body: { id: DOC } };
    await sbom.uploadSbomDocument({ projectId: PROJECT, assetId: ASSET, file, fileName: "bom.json" });
    const c = calls[0];
    assert.equal(c.method, "POST");
    assert.equal(c.body, file);                                   // the Blob itself: the browser sets Content-Length
    assert.equal(c.headers["Content-Type"], "application/json");
    assert.doesNotMatch(c.headers["Content-Type"], /multipart/);
    assert.equal(c.headers.Authorization, "Bearer test-token");
    assert.deepEqual(Object.fromEntries(url().searchParams), { project_id: PROJECT, asset_id: ASSET, file_name: "bom.json" });
  });

  it("a declared multipart type is never sent; the backend detects the format from the bytes", async () => {
    nextResponse = { status: 201, body: { id: DOC } };
    const odd = new File(["x"], "bom.json", { type: "multipart/form-data" });
    await sbom.uploadSbomDocument({ projectId: PROJECT, file: odd, fileName: "bom.json" });
    assert.equal(calls[0].headers["Content-Type"], "application/octet-stream");
    assert.equal(url().searchParams.has("asset_id"), false);
  });

  it("uses a long timeout suitable for the synchronous import", () => {
    assert.ok(sbom.SBOM_UPLOAD_TIMEOUT_MS >= 5 * 60 * 1000);
  });
});

describe("upload error mapping (backend bodies)", () => {
  const fail = async (status: number, detail: unknown) => {
    nextResponse = { status, body: { detail } };
    try {
      await sbom.uploadSbomDocument({ projectId: PROJECT, file: new File(["x"], "x"), fileName: "x" });
    } catch (error) {
      assert.ok(error instanceof ApiError);
      return sbom.describeUploadError(error);
    }
    throw new Error("upload did not fail");
  };

  it("422 failed import keeps document id, status, detected format, errors and warnings", async () => {
    const outcome = await fail(422, {
      message: "The SBOM could not be imported; the attempt was recorded without the file.", document_id: DOC, import_status: "failed",
      validation_status: "invalid", detected_format: "cyclonedx", specification_version: "1.6",
      errors: [{ code: "missing_field", message: "required value 'name' is missing", path: "/components/0/name" }],
      warnings: [{ code: "missing_component_type", message: "component has no type" }],
    });
    assert.deepEqual(outcome, {
      kind: "failed_import", message: "The SBOM could not be imported; the attempt was recorded without the file.", documentId: DOC,
      validationStatus: "invalid", detectedFormat: "cyclonedx", specificationVersion: "1.6",
      errors: [{ code: "missing_field", message: "required value 'name' is missing", path: "/components/0/name" }],
      warnings: [{ code: "missing_component_type", message: "component has no type", path: null }],
    });
  });

  it("409 duplicate exposes the existing document id when the server gives it", async () => {
    assert.deepEqual(await fail(409, { message: "This SBOM document is already imported in this project", existing_document_id: DOC }),
                     { kind: "duplicate", message: "This SBOM document is already imported in this project", existingDocumentId: DOC });
    assert.deepEqual(await fail(409, { message: "This SBOM document is already imported in this project" }),
                     { kind: "duplicate", message: "This SBOM document is already imported in this project", existingDocumentId: null });
  });

  it("other refusals map to their own kinds", async () => {
    assert.equal((await fail(413, "the file is larger than the 20 MiB upload limit")).kind, "too_large");
    assert.equal((await fail(413, "the file is larger than the 20 MiB upload limit")).message, "the file is larger than the 20 MiB upload limit");
    assert.equal((await fail(415, "send the SBOM file itself as the request body, not a multipart form")).kind, "unsupported_body");
    assert.equal((await fail(429, "Too many requests; try again later.")).kind, "rate_limited");
    assert.equal((await fail(503, "SBOM import capacity is busy; try again shortly")).kind, "busy");
    assert.equal((await fail(403, "Insufficient permissions")).kind, "forbidden");
    assert.equal((await fail(404, "Project not found")).message, "Project not found");
    assert.equal((await fail(411, "Content-Length is required for uploads")).kind, "length_required");
  });

  it("an ordinary 422 (request validation) is not mistaken for a failed import", async () => {
    const outcome = await fail(422, [{ loc: ["query", "project_id"], msg: "Input should be a valid UUID", type: "uuid_parsing" }]);
    assert.equal(outcome.kind, "other");
  });

  it("non-API errors become a generic message", () => {
    assert.deepEqual(sbom.describeUploadError(new Error("boom")), { kind: "other", message: "The upload failed unexpectedly." });
  });
});
