import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import type { InventoryRow, ValidationResult } from "../services/specifications.ts";
import { NUCLEI_SPEC_NOTE, clientPrecheck, comparisonLabel, detectFormat, groupIssues, observations, prettyPath, securityLabel, specErrorMessage, utf8Bytes } from "./specifications.ts";
import { NUCLEI_DESCRIPTOR, OPENAPI_DESCRIPTOR, SCANNERS, ZAP_DESCRIPTOR, compatibleProfiles, descriptorForJob, describeOpenApiChecksConfig, isDescriptorJob } from "./assessment.ts";

const row = (over: Partial<InventoryRow>): InventoryRow => ({ path: "/x", method: "GET", operation_id: null, summary: null, tags: [], parameters: [], parameter_count: 0, request_body: false, responses: [], security: "declared", deprecated: false, ...over });
const result = (over: Partial<ValidationResult>): ValidationResult => ({ valid: true, status: "valid", spec_version: "3.0.3", title: null, source_format: "json", errors: [], warnings: [],
  summary: { status: "valid", error_count: 0, warning_count: 0, path_count: 0, operation_count: 0, server_count: 0, redaction_count: 0, inventory_truncated: false, servers_matching: 0, servers_mismatching: 0 },
  servers: [], asset_target: "https://api.example.com", inventory_preview: [], operation_count: 0, path_count: 0, redaction_count: 0, content_sha256: "", submitted_sha256: "", size_bytes: 0, ...over });

describe("JSON/YAML selection and client pre-checks", () => {
  it("detects the format from the first character; the server remains authoritative", () => {
    assert.equal(detectFormat('  {"openapi": "3.0.3"}'), "json");
    assert.equal(detectFormat("openapi: 3.0.3\n"), "yaml");
    assert.equal(detectFormat("[1]"), "json");
  });
  it("blocks empty, oversized and NUL-containing text before any request", () => {
    assert.match(clientPrecheck("   ") ?? "", /Paste or load/);
    assert.equal(clientPrecheck("openapi: 3.0.3"), null);
    assert.match(clientPrecheck("x".repeat(2 * 1024 * 1024 + 1)) ?? "", /limit is 2 MiB/);
    assert.match(clientPrecheck("a\u0000b") ?? "", /NUL/);
    assert.equal(utf8Bytes("é"), 2);
  });
});

describe("labels for server comparison and security state", () => {
  it("distinguishes match, mismatch, relative, unresolved and invalid without granting anything", () => {
    assert.equal(comparisonLabel.match.tone, "ok"); assert.equal(comparisonLabel.mismatch.tone, "warn");
    assert.match(comparisonLabel.mismatch.label, /not covered by this asset/);
    assert.match(comparisonLabel.relative.label, /resolves against the asset URL/);
    assert.equal(comparisonLabel.unresolved.tone, "dim"); assert.equal(comparisonLabel.invalid.tone, "bad");
    assert.equal(securityLabel.none.tone, "warn"); assert.equal(securityLabel.undeclared.tone, "warn"); assert.equal(securityLabel.inherited.tone, "ok");
  });
  it("derives security observations only from the server's result", () => {
    const r = result({ servers: [{ url: "http://a", description: null, kind: "absolute", origin: "http://a", comparison: "mismatch" }, { url: "https://api.example.com", description: null, kind: "absolute", origin: "https://api.example.com", comparison: "match" }],
      inventory_preview: [row({ security: "undeclared" }), row({ security: "none", method: "POST" }), row({ security: "declared" })], redaction_count: 3 });
    assert.deepEqual(observations(r), { noSchemes: false, undeclared: 1, none: 1, mismatchedServers: 1, httpServers: 1, redactions: 3 });
  });
  it("groups issues by area and prettifies JSON pointers", () => {
    const g = groupIssues([{ path: "/paths/~1pets/get/responses", message: "m1" }, { path: "/openapi", message: "m2" }, { path: "", message: "m3" }]);
    assert.deepEqual(g.map((x) => x.area), ["paths", "openapi", "document"]);
    assert.equal(prettyPath("/paths/~1pets~0x/get"), "paths › /pets~x › get");
    assert.equal(prettyPath(""), "document");
  });
});

describe("error mapping", () => {
  it("maps 403/404/409/413/422/network without echoing document content", () => {
    assert.match(specErrorMessage(new ApiError("x", 403), "archive"), /Only administrators/);
    assert.match(specErrorMessage(new ApiError("x", 403), "import"), /permission/);
    assert.match(specErrorMessage(new ApiError("x", 409, "This document is already the current specification (version 2)"), "import"), /version 2/);
    assert.match(specErrorMessage(new ApiError("x", 413), "validate"), /too large/);
    assert.equal(specErrorMessage(new ApiError("x", 422, "Specification failed validation with 1 error(s)"), "import"), "Specification failed validation with 1 error(s)");
    assert.match(specErrorMessage(null, "validate"), /Could not reach/);
    assert.match(specErrorMessage(new ApiError("x", 500), "validate"), /server could not complete/);
  });
});

describe("Day 22 integration: descriptors and the Nuclei note", () => {
  it("adds the offline OpenAPI checks descriptor on the API page without changing Nuclei", () => {
    assert.equal(SCANNERS.length, 3);
    assert.deepEqual([OPENAPI_DESCRIPTOR.module, OPENAPI_DESCRIPTOR.scanner, OPENAPI_DESCRIPTOR.profileKey, OPENAPI_DESCRIPTOR.page, [...OPENAPI_DESCRIPTOR.assetTypes]], ["api", "openapi-checks", "api-openapi-checks", "api-security", ["api"]]);
    assert.deepEqual([NUCLEI_DESCRIPTOR.scanner, NUCLEI_DESCRIPTOR.profileKey, [...NUCLEI_DESCRIPTOR.assetTypes]], ["nuclei-api", "api-passive", ["api"]]);
    assert.ok(OPENAPI_DESCRIPTOR.restrictions.some((r) => /No network access/.test(r)) && OPENAPI_DESCRIPTOR.restrictions.some((r) => /never passed to Nuclei/.test(r)));
    assert.ok(OPENAPI_DESCRIPTOR.behaviour.every((b) => !/request is sent|contacts the API/i.test(b)));
  });
  it("job attribution is by adapter, so Nuclei and OpenAPI-checks histories do not mix", () => {
    assert.equal(descriptorForJob({ module: "api", scanner: "openapi-checks" })?.key, "openapi");
    assert.equal(descriptorForJob({ module: "api", scanner: "nuclei-api" })?.key, "nuclei");
    assert.equal(descriptorForJob({ module: "api", scanner: "future-adapter" })?.key, "nuclei");   // module fallback
    assert.equal(isDescriptorJob(NUCLEI_DESCRIPTOR, { module: "api", scanner: "openapi-checks" }), false);
    assert.equal(isDescriptorJob(OPENAPI_DESCRIPTOR, { module: "api", scanner: "openapi-checks" }), true);
    assert.equal(isDescriptorJob(ZAP_DESCRIPTOR, { module: "web", scanner: "zap-baseline" }), true);
  });
  it("profiles are matched per adapter: the openapi-checks profile never appears for Nuclei and vice versa", () => {
    const profiles = [
      { id: "n", key: "api-passive", module: "api", scanner_adapter: "nuclei-api", is_enabled: true, supported_asset_types: ["api"] },
      { id: "o", key: "api-openapi-checks", module: "api", scanner_adapter: "openapi-checks", is_enabled: true, supported_asset_types: ["api"] },
    ] as never;
    assert.deepEqual(compatibleProfiles(NUCLEI_DESCRIPTOR, profiles, "api").map((p: { id: string }) => p.id), ["n"]);
    assert.deepEqual(compatibleProfiles(OPENAPI_DESCRIPTOR, profiles, "api").map((p: { id: string }) => p.id), ["o"]);
  });
  it("describes the openapi-checks profile config honestly", () => {
    const rows = describeOpenApiChecksConfig({ max_duration_minutes: 5, checks: "baseline" });
    assert.deepEqual(rows.map((r) => [r.label, r.value]), [["Checks", "baseline"], ["Input", "Current imported specification"], ["Network", "None"], ["Maximum duration", "5 min"]]);
  });
  it("carries the four fixed Nuclei statements", () => {
    assert.equal(NUCLEI_SPEC_NOTE.length, 4);
    assert.ok(NUCLEI_SPEC_NOTE.some((l) => /base URL only/.test(l)) && NUCLEI_SPEC_NOTE.some((l) => /not passed to Nuclei/.test(l)) && NUCLEI_SPEC_NOTE.some((l) => /does not expand the authorization scope/.test(l)));
  });
});
