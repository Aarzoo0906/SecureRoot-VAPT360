import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { registrableAssetTypes, ASSET_TYPES, isRegistrableAssetType } from "../services/assets.ts";
import type { ImageScanResult } from "../services/container.ts";
import { validateImageReference, validateTarget } from "./assets.ts";
import {
  canImport, CREDENTIAL_REF, driftNote, pullErrorHint, registryErrorMessage, imageTab, validateRegistryForm, exportFileName, filenameFromDisposition, formatBytes, imageState, normaliseRegistryHost, shortDigest,
} from "./container.ts";
import { parseModuleList } from "./modules.ts";

const D = "sha256:" + "a".repeat(64);

const result = (over: Partial<ImageScanResult> = {}): ImageScanResult => ({
  id: "r1", scan_job_id: "j1", image_reference: "ghcr.io/org/app:1", tag: "1", requested_digest: null, resolved_digest: D,
  index_digest: D, manifest_digest: D, config_digest: D, manifest_media_type: "x", platform: "linux/amd64", layer_count: 3,
  compressed_bytes: 1, uncompressed_bytes: 1, scanner: "syft-image", scanner_version: "1.57.2", sbom_format: "cyclonedx-json",
  sbom_sha256: "b".repeat(64), sbom_size: 10, import_status: "pending", import_error_code: null, sbom_document_id: null,
  imported_at: null, created_at: "2026-12-04T10:00:00Z", digest_changed: false, ...over,
});
const job = (status: string, created = "2026-12-04T11:00:00Z") =>
  ({ id: "j", status, outcome: null, error_message: null, created_at: created, started_at: null, finished_at: null });

describe("image references (mirror of reference.py)", () => {
  for (const ok of ["alpine", "alpine:3.19", "ghcr.io/org/team/app:v1.2.3", `registry.example.com:5000/app@${D}`, "quay.io/org/app_x.y-z:2"]) {
    it(`accepts ${ok}`, () => assert.equal(validateImageReference(ok), null));
  }
  for (const bad of ["https://ghcr.io/org/app:1", "ghcr.io/org/app:1;rm -rf /", "ghcr.io/org/app:$(id)", "ghcr.io/Org/App:1",
                     "10.0.0.5/app:1", "localhost:5000/app:1", "ghcr.io/org/app@md5:abc", "ghcr.io/org/app:1 2", `a@${D}@${D}`,
                     "ghcr.io/org/app:" + "x".repeat(129), "ghcr.io/org//app:1"]) {
    it(`refuses ${bad.slice(0, 40)}`, () => assert.notEqual(validateImageReference(bad), null));
  }
  it("is the container_image target validator", () => {
    assert.equal(validateTarget("container_image", "ghcr.io/org/app:1"), null);
    assert.match(validateTarget("container_image", "") ?? "", /required/);
  });
});

describe("container asset type is offered only with the module", () => {
  it("keeps the core list unchanged", () => {
    assert.deepEqual(registrableAssetTypes(false), ASSET_TYPES);
    assert.ok(!ASSET_TYPES.includes("container_image"));
    assert.deepEqual(registrableAssetTypes(true), [...ASSET_TYPES, "container_image"]);
    assert.ok(isRegistrableAssetType("container_image"));
  });
  it("knows the module key", () => {
    const parsed = parseModuleList({ modules: [{ key: "container-scanning", name: "C", description: "d", version: "0.1.0" },
                                               { key: "unknown", name: "x", description: "x", version: "1.0.0" }] });
    assert.deepEqual(parsed.map((m) => m.key), ["container-scanning"]);
  });
});

describe("registry hosts and credential references", () => {
  it("normalises like the backend", () => {
    assert.equal(normaliseRegistryHost(" GHCR.io "), "ghcr.io");
    assert.equal(normaliseRegistryHost("registry-1.docker.io"), "docker.io");
    assert.equal(normaliseRegistryHost("registry.example.com:5000"), "registry.example.com:5000");
    for (const bad of ["10.0.0.1", "localhost", "registry.internal", "ghcr.io:0", "ghcr.io:99999", "https://ghcr.io", "a:b:c", "nodot"]) {
      assert.equal(normaliseRegistryHost(bad), null, bad);
    }
  });
  it("accepts only secret names", () => {
    assert.ok(CREDENTIAL_REF.test("ghcr-acme"));
    for (const bad of ["Upper", "../x", "with space", "a".repeat(65), "", "tok:en"]) assert.ok(!CREDENTIAL_REF.test(bad), bad);
  });
});

describe("registry form and tabs", () => {
  it("validates the registry form like the backend", () => {
    const base = { name: "GHCR", host: "ghcr.io", auth_mode: "anonymous" as const, credential_ref: null, is_enabled: true };
    assert.deepEqual(validateRegistryForm(base, false), {});
    assert.deepEqual(Object.keys(validateRegistryForm({ ...base, name: " ", host: "10.0.0.1" }, false)).sort(), ["host", "name"]);
    assert.deepEqual(Object.keys(validateRegistryForm({ ...base, host: "bad host" }, true)), []);       // host is fixed when editing
    assert.ok(validateRegistryForm({ ...base, auth_mode: "secret_ref", credential_ref: "hunter2 password" }, false).credential_ref);
    assert.deepEqual(validateRegistryForm({ ...base, auth_mode: "secret_ref", credential_ref: "ghcr-acme" }, false), {});
  });
  it("falls back to the overview tab", () => {
    assert.equal(imageTab("history"), "history");
    assert.equal(imageTab("bogus"), "overview");
    assert.equal(imageTab(undefined), "overview");
  });
  it("refuses a backslash in a reference", () => assert.notEqual(validateImageReference("ghcr.io/org/app" + String.fromCharCode(92) + ":1"), null));
});

describe("image state and formatting", () => {
  it("derives one state from the latest job and result", () => {
    assert.equal(imageState({ latest_job: null, latest_result: null }), "never_scanned");
    assert.equal(imageState({ latest_job: job("running"), latest_result: result() }), "scanning");
    assert.equal(imageState({ latest_job: job("failed"), latest_result: result() }), "scan_failed");
    assert.equal(imageState({ latest_job: job("failed", "2026-12-04T09:00:00Z"), latest_result: result() }), "import_pending");
    assert.equal(imageState({ latest_job: job("completed"), latest_result: result({ import_status: "imported" }) }), "ready");
    assert.equal(imageState({ latest_job: null, latest_result: result({ import_status: "failed" }) }), "import_failed");
  });
  it("offers import only for pending results", () => {
    assert.ok(canImport(result()));
    assert.ok(!canImport(result({ import_status: "imported" })) && !canImport(null));
  });
  it("formats digests, sizes, drift and file names", () => {
    assert.equal(shortDigest(D), "sha256:aaaaaaaaaaaa");
    assert.equal(shortDigest(null), "—");
    assert.equal(formatBytes(0), "0 B");
    assert.equal(formatBytes(1536), "1.5 KiB");
    assert.equal(formatBytes(5 * 1024 ** 3), "5.0 GiB");
    assert.equal(formatBytes(-1), "—");
    assert.equal(driftNote(result()), null);
    assert.match(driftNote(result({ digest_changed: true })) ?? "", /different digest/);
    assert.equal(exportFileName(D, "csv"), "image-vulnerabilities-aaaaaaaaaaaa.csv");
    assert.equal(filenameFromDisposition('attachment; filename="image-vulnerabilities-abc.csv"'), "image-vulnerabilities-abc.csv");
    assert.equal(filenameFromDisposition('attachment; filename="../../etc/passwd"'), null);
  });
});

describe("registry error messages (2026-12-10)", () => {
  it("maps fixed registry API codes and client validation messages", () => {
    assert.match(registryErrorMessage("registry_not_allowed_by_operator", "x"), /operator has not allowed/);
    assert.match(registryErrorMessage("registry_already_registered", "x"), /already registered/);
    assert.match(registryErrorMessage("invalid registry host", "x"), /public registry host/);
  });

  it("falls back for unknown or missing codes instead of inventing one", () => {
    assert.equal(registryErrorMessage("something_else", "fallback"), "fallback");
    assert.equal(registryErrorMessage(null, "fallback"), "fallback");
    assert.equal(registryErrorMessage(undefined, "fallback"), "fallback");
  });

  it("explains pull and credential codes found in a sanitised job message", () => {
    assert.match(pullErrorHint("authentication_failed: the registry refused the credentials") ?? "", /wrong, expired or revoked/);
    assert.match(pullErrorHint("credential_registry_mismatch") ?? "", /different registry host/);
    assert.match(pullErrorHint("registry_rate_limited: retry") ?? "", /rate limit/);
    assert.equal(pullErrorHint("syft exceeded its time limit"), null);
    assert.equal(pullErrorHint(null), null);
    assert.equal(pullErrorHint(""), null);
  });
});
