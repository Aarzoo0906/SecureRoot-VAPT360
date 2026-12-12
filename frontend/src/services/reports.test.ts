import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let next: () => Response = () => new Response("{}", { status: 200 });
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {},
    body: typeof init?.body === "string" ? JSON.parse(init.body) : init?.body });
  return next();
};
const { ApiError, tokenStore } = await import("./api.ts");
const reports = await import("./reports.ts");
const B = "http://127.0.0.1:8000/api/v1/projects";
const PDF = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d]); // "%PDF-"

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("tok"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("reports service", () => {
  it("previews with a JSON body and the bearer token", async () => {
    next = () => new Response(JSON.stringify({ finding_count: 4, too_large: false }), { status: 200, headers: { "Content-Type": "application/json" } });
    const p = await reports.previewReport("p 1", { severities: ["high"] });
    assert.equal(calls[0].url, `${B}/p%201/reports/preview`);
    assert.equal(calls[0].method, "POST");
    assert.deepEqual(calls[0].body, { severities: ["high"] });
    assert.equal(calls[0].headers.Authorization, "Bearer tok");
    assert.equal(p.finding_count, 4);
  });
  it("downloads the PDF bytes with filename and report id", async () => {
    next = () => new Response(PDF, { status: 200, headers: {
      "Content-Type": "application/pdf", "Content-Disposition": 'attachment; filename="AutoInspect-Report-A-B-20261113.pdf"', "X-Report-Id": "VAPT-20261113-ABC123" } });
    const r = await reports.generateReportPdf("p1", {});
    assert.equal(calls[0].url, `${B}/p1/reports/pdf`);
    assert.equal(calls[0].method, "POST");
    assert.deepEqual(new Uint8Array(await r.blob.arrayBuffer()), PDF);
    assert.equal(r.filename, "AutoInspect-Report-A-B-20261113.pdf");
    assert.equal(r.reportId, "VAPT-20261113-ABC123");
  });
  it("turns JSON error bodies into ApiError (validation, permission, renderer)", async () => {
    for (const [status, detail] of [[422, "2 selected asset(s) do not belong to this project"], [403, "Insufficient permissions"],
      [503, "PDF rendering is not available on this server"], [500, "Report generation failed (reference VAPT-20261113-ABC123)"]] as const) {
      next = () => new Response(JSON.stringify({ detail }), { status, headers: { "Content-Type": "application/json" } });
      await assert.rejects(reports.generateReportPdf("p1", {}), (e: unknown) => e instanceof ApiError && e.status === status && e.message === detail);
    }
  });
  it("clears the session on 401", async () => {
    let notified = 0;
    const off = tokenStore.onUnauthorized(() => { notified += 1; });
    next = () => new Response("{}", { status: 401 });
    await assert.rejects(reports.generateReportPdf("p1", {}), (e: unknown) => e instanceof ApiError && e.status === 401);
    assert.equal(tokenStore.get(), null);
    assert.equal(notified, 1);
    off();
  });
  it("reports an unreachable backend", async () => {
    globalThis.fetch = async () => { throw new TypeError("fetch failed"); };
    await assert.rejects(reports.generateReportPdf("p1", {}), (e: unknown) => e instanceof ApiError && /reach the backend/.test(e.message));
  });
});

describe("filenameFromDisposition", () => {
  it("parses quoted and bare filenames and rejects absence", () => {
    assert.equal(reports.filenameFromDisposition('attachment; filename="X.pdf"'), "X.pdf");
    assert.equal(reports.filenameFromDisposition("attachment; filename=X.pdf"), "X.pdf");
    assert.equal(reports.filenameFromDisposition("attachment"), null);
    assert.equal(reports.filenameFromDisposition(null), null);
  });
});
