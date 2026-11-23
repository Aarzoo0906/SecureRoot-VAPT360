import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: {} };
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  const headers = (init?.headers as Record<string, string>) ?? {};
  calls.push({ url: String(input), method: init?.method ?? "GET", headers, body: typeof init?.body === "string" ? JSON.parse(init.body) : init?.body });
  const { status, body } = nextResponse;
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};
const { ApiError, tokenStore } = await import("./api.ts");
const findings = await import("./findings.ts");
const B = "http://127.0.0.1:8000/api/v1/findings";

const COMMENT = { id: "c1", finding_id: "f1", author_id: "u1", author_email: "analyst@example.com", author_name: "Ana Lyst",
  body: "<b>not html</b>", created_at: "2026-11-13T09:00:00Z", redacted: false };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("tok"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("finding comments service", () => {
  it("lists comments with paging and the bearer token", async () => {
    nextResponse = { status: 200, body: { items: [COMMENT], total: 1, limit: 50, offset: 0 } };
    const page = await findings.listComments("f1");
    assert.equal(calls[0].url, `${B}/f1/comments?limit=50&offset=0`);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].headers.Authorization, "Bearer tok");
    assert.equal(page.items[0].body, "<b>not html</b>");
    await findings.listComments("f/1", 10, 20);
    assert.equal(calls[1].url, `${B}/f%2F1/comments?limit=10&offset=20`);
  });
  it("posts a comment as a JSON body with only the text", async () => {
    nextResponse = { status: 201, body: { ...COMMENT, redacted: true } };
    const created = await findings.addComment("f1", "retest done");
    assert.equal(calls[0].url, `${B}/f1/comments`);
    assert.equal(calls[0].method, "POST");
    assert.deepEqual(calls[0].body, { body: "retest done" });
    assert.equal(created.redacted, true);
  });
  it("surfaces validation and permission errors as ApiError", async () => {
    nextResponse = { status: 422, body: { detail: "comment must not be empty" } };
    await assert.rejects(findings.addComment("f1", " "), (e: unknown) => e instanceof ApiError && e.status === 422);
    nextResponse = { status: 403, body: { detail: "Insufficient permissions" } };
    await assert.rejects(findings.addComment("f1", "x"), (e: unknown) => e instanceof ApiError && e.status === 403);
  });
});

describe("status update with optimistic concurrency", () => {
  it("sends expected_status with the change", async () => {
    nextResponse = { status: 200, body: { id: "f1", status: "confirmed" } };
    await findings.updateStatus("f1", { status: "confirmed", expected_status: "open" });
    assert.equal(calls[0].url, `${B}/f1/status`);
    assert.equal(calls[0].method, "PATCH");
    assert.deepEqual(calls[0].body, { status: "confirmed", expected_status: "open" });
  });
  it("reports a stale update as a 409 ApiError", async () => {
    nextResponse = { status: 409, body: { detail: "finding status changed to in_progress since it was loaded" } };
    await assert.rejects(findings.updateStatus("f1", { status: "confirmed", expected_status: "open" }),
      (e: unknown) => e instanceof ApiError && e.status === 409);
  });
  it("passes the Day 24 detail fields through", async () => {
    nextResponse = { status: 200, body: { id: "f1", project_name: "Acme", comment_count: 2, evidence_seen_at: null, evidence_scan_job_id: null } };
    const d = await findings.getFinding("f1");
    assert.equal(d.project_name, "Acme"); assert.equal(d.comment_count, 2); assert.equal(d.evidence_seen_at, null);
  });
});

describe("list filters and bulk triage (2026-11-23)", () => {
  it("sends module and cwe_id as query parameters", async () => {
    nextResponse = { status: 200, body: { items: [], total: 0, limit: 25, offset: 0 } };
    await findings.listFindings({ module: "web", cwe_id: "CWE-79", severity: ["high"], limit: 25, offset: 0 });
    const url = new URL(calls[0].url);
    assert.equal(url.pathname, "/api/v1/findings");
    assert.equal(url.searchParams.get("module"), "web");
    assert.equal(url.searchParams.get("cwe_id"), "CWE-79");
    assert.deepEqual(url.searchParams.getAll("severity"), ["high"]);
  });

  it("posts the bulk body and returns per-item results", async () => {
    const body = { changed: 1, failed: 1, results: [{ id: "f1", ok: true, changed: true }, { id: "f2", ok: false, error: "Finding not found" }] };
    nextResponse = { status: 200, body };
    const result = await findings.bulkUpdateStatus({ finding_ids: ["f1", "f2"], status: "false_positive", reason: "scanner noise" });
    assert.equal(calls[0].url, `${B}/bulk-status`);
    assert.equal(calls[0].method, "POST");
    assert.deepEqual(calls[0].body, { finding_ids: ["f1", "f2"], status: "false_positive", reason: "scanner noise" });
    assert.deepEqual(result, body);
  });

  it("surfaces a viewer's 403 as an ApiError", async () => {
    nextResponse = { status: 403, body: { detail: "Insufficient permissions" } };
    await assert.rejects(findings.bulkUpdateStatus({ finding_ids: ["f1"], status: "confirmed" }),
      (e: unknown) => e instanceof ApiError && e.status === 403);
  });
});
