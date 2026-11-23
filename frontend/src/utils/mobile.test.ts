import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { Asset } from "../services/assets.ts";
import {
  MAX_APK_BYTES, androidAssets, apkFileProblem, formatBytes, isMobsfJob, mobileExecutionSummary, permissionFromTitle,
} from "./mobile.ts";

const PK = new Uint8Array([0x50, 0x4b, 0x03, 0x04]);

describe("APK file checks (mirror of the server's first checks)", () => {
  it("accepts a plain .apk with the ZIP signature", () => {
    assert.equal(apkFileProblem({ name: "lab-app.apk", size: 2048 }, PK), null);
    assert.equal(apkFileProblem({ name: "My App 1.2.APK", size: 10 }), null);
  });
  it("refuses IPA, other extensions, odd names, empty and oversized files", () => {
    assert.match(apkFileProblem({ name: "bank.ipa", size: 10 }) ?? "", /IPA/);
    assert.match(apkFileProblem({ name: "app.zip", size: 10 }) ?? "", /\.apk/);
    assert.match(apkFileProblem({ name: "app;rm.apk", size: 10 }) ?? "", /Rename/);
    assert.match(apkFileProblem({ name: "a.apk", size: 0 }) ?? "", /empty/);
    assert.match(apkFileProblem({ name: "a.apk", size: MAX_APK_BYTES + 1 }) ?? "", /limit/);
  });
  it("refuses a file whose first bytes are not a ZIP header", () => {
    assert.match(apkFileProblem({ name: "a.apk", size: 10 }, new Uint8Array([0x25, 0x50, 0x44, 0x46])) ?? "", /not an APK/);
    assert.match(apkFileProblem({ name: "a.apk", size: 10 }, new Uint8Array([0x50])) ?? "", /not an APK/);
  });
  it("formats sizes", () => {
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(2048), "2.0 KiB");
    assert.equal(formatBytes(MAX_APK_BYTES), "100.0 MiB");
  });
});

describe("asset and job selection", () => {
  const base = { project_id: "p", description: null, is_in_scope: true, created_at: "", updated_at: "" };
  const assets: Asset[] = [
    { ...base, id: "a", name: "Android", asset_type: "mobile_application", target: "com.a", attributes: { platform: "android" } },
    { ...base, id: "i", name: "iOS", asset_type: "mobile_application", target: "com.i", attributes: { platform: "ios" } },
    { ...base, id: "w", name: "Web", asset_type: "web_application", target: "https://x", attributes: {} },
  ];
  it("offers only Android mobile assets", () => {
    assert.deepEqual(androidAssets(assets).map((a) => a.id), ["a"]);
  });
  it("recognises mobile jobs", () => {
    assert.equal(isMobsfJob({ scanner: "mobsf-static", module: "mobile" }), true);
    assert.equal(isMobsfJob({ scanner: "nmap-discovery", module: "network" }), false);
  });
});

describe("execution summary", () => {
  it("renders the metadata MobSF produced, honestly", () => {
    const rows = mobileExecutionSummary({
      status: "succeeded", app_name: "Lab App", package_name: "com.vapt360.labapp", version_name: "1.0", min_sdk: "21", target_sdk: "34",
      security_score: 42, permissions_total: 3, permissions_dangerous: 2, permissions_signature: 0, finding_count: 9,
      mobsf_version: "v4.6.4", mobsf_scan_deleted: true,
    });
    const byLabel = Object.fromEntries(rows.map((r) => [r.label, r.value]));
    assert.equal(byLabel["MobSF security score"], "42 / 100");
    assert.equal(byLabel.Permissions, "3 requested · 2 dangerous · 0 signature");
    assert.match(byLabel.Analyzer, /static only/);
    assert.equal(byLabel.Completeness, "All analysis steps completed");
  });
  it("flags an incomplete analysis and hides unknown scores", () => {
    const rows = mobileExecutionSummary({ status: "succeeded", analysis_incomplete: true, failed_steps: "Decompiling with JADX", security_score: -1 });
    const byLabel = Object.fromEntries(rows.map((r) => [r.label, r.value]));
    assert.match(byLabel.Completeness, /^INCOMPLETE: Decompiling with JADX/);
    assert.equal(byLabel["MobSF security score"], undefined);
  });
  it("extracts permissions from finding titles", () => {
    assert.equal(permissionFromTitle("Dangerous Android permission requested: android.permission.CAMERA"), "android.permission.CAMERA");
    assert.equal(permissionFromTitle("Debug Enabled For App"), null);
  });
});

describe("Mobile Security page guards", () => {
  const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "");
  const page = strip(readFileSync(new URL("../pages/MobileAssessment.tsx", import.meta.url), "utf8"));
  const app = readFileSync(new URL("../App.tsx", import.meta.url), "utf8");
  it("is routed instead of the placeholder", () => {
    assert.match(app, /currentPage === "mobile-security" \? \(/);
    assert.match(app, /<MobileAssessmentPage /);
  });
  it("queues with the chosen artifact only when approved, and validates files before upload", () => {
    assert.match(page, /createScanJob\(projectId, \{ asset_id: asset\.id, profile_id: profile\.id, artifact_id: artifact\.id \}\)/);
    assert.match(page, /disabled=\{!approved \|\| !artifact \|\| !profile \|\| queueing\}/);
    assert.match(page, /apkFileProblem\(file, head\)/);
    assert.match(page, /runExclusive\(inFlight/);
  });
  it("never claims dynamic analysis and keeps the summary admin-only", () => {
    assert.match(page, /Static analysis only/);
    assert.match(page, /enabled: isAdmin && terminal/);
    assert.ok(!/dangerouslySetInnerHTML/.test(page));
  });
});

// --------------------------------------------------------------------------
// Upload service: raw body, explicit type, file name in the query
// --------------------------------------------------------------------------
type Recorded = { url: string; method: string; type: string | null; body: unknown };
const calls: Recorded[] = [];
let next: () => Response = () => new Response("{}", { status: 201, headers: { "Content-Type": "application/json" } });
const realFetch = globalThis.fetch;
const { ApiError, tokenStore } = await import("../services/api.ts");
const svc = await import("../services/mobile.ts");

describe("mobile artifact service", () => {
  beforeEach(() => {
    calls.length = 0; tokenStore.set("tok");
    globalThis.fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({ url: String(input), method: init?.method ?? "GET", type: headers.get("Content-Type"), body: init?.body });
      return next();
    };
  });
  afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

  it("uploads the file as-is with the APK content type", async () => {
    next = () => new Response(JSON.stringify({ id: "x" }), { status: 201, headers: { "Content-Type": "application/json" } });
    const blob = new Blob([PK]);
    await svc.uploadMobileArtifact("asset 1", blob, "lab app.apk");
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, "http://127.0.0.1:8000/api/v1/assets/asset%201/mobile-artifacts?file_name=lab+app.apk");
    assert.equal(calls[0].type, "application/vnd.android.package-archive");
    assert.equal(calls[0].body, blob);
  });
  it("surfaces server refusals as ApiError with the server's reason", async () => {
    next = () => new Response(JSON.stringify({ detail: "the APK has an excessive overall compression ratio (possible zip bomb)" }),
                              { status: 422, headers: { "Content-Type": "application/json" } });
    await assert.rejects(svc.uploadMobileArtifact("a", new Blob([PK]), "a.apk"),
      (e: unknown) => e instanceof ApiError && e.status === 422 && /zip bomb/.test(e.message));
  });
  it("lists and deletes with the right verbs", async () => {
    next = () => new Response("[]", { status: 200, headers: { "Content-Type": "application/json" } });
    await svc.listMobileArtifacts("a");
    next = () => new Response(null, { status: 204 });
    await svc.deleteMobileArtifact("m 1");
    assert.deepEqual([calls[0].method, calls[1].method, calls[1].url], ["GET", "DELETE", "http://127.0.0.1:8000/api/v1/mobile-artifacts/m%201"]);
  });
});
