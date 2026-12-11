import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";

import {
  getComponentVulnerabilities, getRelatedFindings, getSbomVulnerability, listSbomVulnerabilities, startVulnerabilityAnalysis,
  VulnerabilityInputError,
} from "./sbomVulnerabilities.ts";

const PROJECT = "44444444-0000-4000-8000-000000000001";
const calls: { url: string; method: string }[] = [];
let original: typeof globalThis.fetch;

beforeEach(() => {
  calls.length = 0;
  original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), method: init?.method ?? "GET" });
    return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = original;
});

describe("sbomVulnerabilities service", () => {
  it("sends only validated parameters", async () => {
    await listSbomVulnerabilities({ projectId: PROJECT, q: " lodash ", matchClass: "confirmed", severity: "high", source: "osv",
                                    ecosystem: "npm", sort: "match", limit: 25, offset: 50 });
    const url = new URL(calls[0].url);
    assert.equal(url.pathname, "/api/v1/sbom/vulnerabilities");
    assert.deepEqual(Object.fromEntries(url.searchParams), { project_id: PROJECT, q: "lodash", match_class: "confirmed", ecosystem: "npm",
                                                             severity: "high", source: "osv", sort: "match", limit: "25", offset: "50" });
  });

  it("rejects invalid input before any request", async () => {
    const bad = [
      () => listSbomVulnerabilities({ projectId: "nope" }),
      () => listSbomVulnerabilities({ projectId: PROJECT, limit: 201 }),
      () => listSbomVulnerabilities({ projectId: PROJECT, q: "x".repeat(201) }),
      () => listSbomVulnerabilities({ projectId: PROJECT, matchClass: "no_match" as never }),
      () => getSbomVulnerability("../etc/passwd", PROJECT),
      () => getRelatedFindings("CVE 2021", PROJECT),
      () => getComponentVulnerabilities("A".repeat(64), PROJECT),
      () => startVulnerabilityAnalysis("not-a-uuid"),
    ];
    for (const call of bad) await assert.rejects(call(), VulnerabilityInputError);
    assert.equal(calls.length, 0);
  });

  it("encodes ids in paths and starts analyses with POST", async () => {
    await getSbomVulnerability("GHSA-jfh8-c2jp-5v3q", PROJECT);
    await getComponentVulnerabilities("a".repeat(64), PROJECT);
    await startVulnerabilityAnalysis(PROJECT);
    assert.equal(new URL(calls[0].url).pathname, "/api/v1/sbom/vulnerabilities/GHSA-jfh8-c2jp-5v3q");
    assert.equal(new URL(calls[1].url).pathname, `/api/v1/sbom/components/${"a".repeat(64)}/vulnerabilities`);
    assert.deepEqual([calls[2].method, new URL(calls[2].url).pathname], ["POST", "/api/v1/sbom/vulnerability-analyses"]);
  });
});
