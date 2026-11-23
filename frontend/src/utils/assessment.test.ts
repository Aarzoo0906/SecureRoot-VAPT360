import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Asset, AssetAuthorizationStatus } from "../services/assets.ts";
import type { ScanProfile } from "../services/scanProfiles.ts";
import {
  NUCLEI_DESCRIPTOR, NUCLEI_DISABLED_TEMPLATES, NUCLEI_ENABLED_TEMPLATES, NUCLEI_TEMPLATES_RELEASE, NUCLEI_TLS_DISABLED_REASON, NUCLEI_VERSION, NUCLEI_ZERO_WARNING,
  SCANNERS, WORKER_TARGET_NOTE, ZAP_CRAWL_WARNING, ZAP_DESCRIPTOR, ZAP_PASSIVE_NOTE,
  canViewRunSummary, compatibleAssets, compatibleProfiles, describeNucleiConfig, describeZapConfig, descriptorForJob, descriptorForPage,
  findingsFilter, isDescriptorJob, privateTargetWarning, runSummary, submissionBlockers, submissionBody,
} from "./assessment.ts";

const asset = (asset_type: Asset["asset_type"], target: string, id = target): Asset =>
  ({ id, project_id: "p", name: id, asset_type, target, description: null, attributes: {}, is_in_scope: false, created_at: "", updated_at: "" } as unknown as Asset);
const profile = (over: Partial<ScanProfile>): ScanProfile =>
  ({ id: "x", key: "k", name: "n", description: null, module: "web", scanner_adapter: "zap-baseline", adapter_implemented: true, supported_asset_types: ["web_application"], config: {}, is_enabled: true, created_at: "", updated_at: "", ...over }) as ScanProfile;
const decision = (approved: boolean): AssetAuthorizationStatus =>
  ({ asset_id: "a", project_id: "p", asset_type: "web_application", target: "https://x", scan_module: "web", approved, reason: approved ? "approved" : "asset_excluded", detail: "", authorization_id: null, authorization_reference: null, approval_id: null, approval_version: null, approved_by_id: null, approved_at: null, evaluated_at: "", evaluations: [] });
const WEB = profile({ id: "web", key: "web-passive", module: "web", scanner_adapter: "zap-baseline", supported_asset_types: ["web_application"] });
const API = profile({ id: "api", key: "api-passive", module: "api", scanner_adapter: "nuclei-api", supported_asset_types: ["api"] });
const NET = profile({ id: "net", key: "network-discovery", module: "network", scanner_adapter: "nmap-discovery", supported_asset_types: ["domain", "ip_address", "network_range"] });

describe("scanner descriptors: mapping", () => {
  it("maps ZAP to web/web_application/web-passive and Nuclei to api/api/api-passive", () => {
    assert.deepEqual([ZAP_DESCRIPTOR.module, ZAP_DESCRIPTOR.scanner, ZAP_DESCRIPTOR.profileKey, [...ZAP_DESCRIPTOR.assetTypes]], ["web", "zap-baseline", "web-passive", ["web_application"]]);
    assert.deepEqual([NUCLEI_DESCRIPTOR.module, NUCLEI_DESCRIPTOR.scanner, NUCLEI_DESCRIPTOR.profileKey, [...NUCLEI_DESCRIPTOR.assetTypes]], ["api", "nuclei-api", "api-passive", ["api"]]);
    assert.equal(SCANNERS.length, 3);   // ZAP, Nuclei, offline OpenAPI checks (Day 23)
    assert.equal(descriptorForPage("web-security").key, "zap"); assert.equal(descriptorForPage("api-security").key, "nuclei"); assert.equal(descriptorForPage("other").key, "zap");
    assert.equal(descriptorForJob({ module: "api", scanner: "nuclei-api" })?.key, "nuclei");
    assert.equal(descriptorForJob({ module: "network", scanner: "nmap-discovery" }), null);
  });
});

describe("compatibility", () => {
  const assets = [asset("web_application", "https://shop.example.com/app"), asset("api", "https://api.example.com/v2"), asset("ip_address", "192.0.2.10"), asset("domain", "example.com")];
  it("offers only the scanner's asset type", () => {
    assert.deepEqual(compatibleAssets(ZAP_DESCRIPTOR, assets).map((a) => a.asset_type), ["web_application"]);
    assert.deepEqual(compatibleAssets(NUCLEI_DESCRIPTOR, assets).map((a) => a.asset_type), ["api"]);
  });
  it("offers only enabled profiles of the scanner's module and adapter that the server lists for the asset type", () => {
    const all = [WEB, API, NET, profile({ id: "web-off", module: "web", is_enabled: false }), profile({ id: "web-other-adapter", module: "web", scanner_adapter: "other" })];
    assert.deepEqual(compatibleProfiles(ZAP_DESCRIPTOR, all, "web_application").map((p) => p.id), ["web"]);
    assert.deepEqual(compatibleProfiles(ZAP_DESCRIPTOR, all, "api"), []);          // web app scanner never offered for an API asset
    assert.deepEqual(compatibleProfiles(NUCLEI_DESCRIPTOR, all, "api").map((p) => p.id), ["api"]);
    assert.deepEqual(compatibleProfiles(NUCLEI_DESCRIPTOR, all, "web_application"), []);
  });
  it("identifies history rows per scanner", () => {
    assert.equal(isDescriptorJob(ZAP_DESCRIPTOR, { module: "web", scanner: "zap-baseline" }), true);
    assert.equal(isDescriptorJob(ZAP_DESCRIPTOR, { module: "api", scanner: "nuclei-api" }), false);
    assert.equal(isDescriptorJob(NUCLEI_DESCRIPTOR, { module: "network", scanner: "nmap-discovery" }), false);
  });
});

describe("ZAP description", () => {
  it("states passive-only, crawl warning, worker-time target note and the real spider bounds", () => {
    assert.ok(ZAP_DESCRIPTOR.warnings.includes(ZAP_CRAWL_WARNING) && ZAP_DESCRIPTOR.warnings.includes(ZAP_PASSIVE_NOTE) && ZAP_DESCRIPTOR.warnings.includes(WORKER_TARGET_NOTE));
    assert.ok(ZAP_CRAWL_WARNING.startsWith("ZAP Baseline crawls the asset's origin subtree, not just its homepage."));
    assert.ok(ZAP_DESCRIPTOR.restrictions.some((r) => r.includes("depth 1–5") && r.includes("50 children") && r.includes("10 minutes")));
    assert.ok(ZAP_DESCRIPTOR.restrictions.some((r) => /No active scanning/.test(r)) && ZAP_DESCRIPTOR.restrictions.some((r) => /authentication/.test(r)));
    assert.ok(ZAP_DESCRIPTOR.behaviour.some((b) => /spider/.test(b)) && ZAP_DESCRIPTOR.behaviour.some((b) => /passive scanner/.test(b)));
    assert.ok(!ZAP_DESCRIPTOR.behaviour.some((b) => /active scan/i.test(b) && !/No active/.test(b)));
  });
  it("describes the seeded web-passive config with adapter defaults and no invented options", () => {
    const rows = describeZapConfig({ max_duration_minutes: 60, mode: "passive", max_depth: 3, follow_redirects: true });
    assert.deepEqual(rows.map((r) => [r.label, r.value]), [
      ["Mode", "Passive"], ["Crawl depth", "3"], ["Children per node", "10"], ["Crawl time", "2 min"], ["Alert cap", "500"], ["Follow redirects", "Yes"], ["Maximum duration", "60 min"],
    ]);
    assert.ok(rows[1].note.includes("1–5") && rows[2].note.includes("50") && rows[3].note.includes("10 min"));
    assert.deepEqual(describeZapConfig({ max_depth: 5, spider_max_children: 50, spider_max_minutes: 10, max_alerts: 2000, extra: "x" }).at(-1), { label: "extra", value: "x", note: "additional profile key (shown as stored)" });
  });
});

describe("Nuclei description", () => {
  it("lists exactly 3 enabled HTTP templates and 4 disabled TLS templates with versions and the proxy reason", () => {
    assert.equal(NUCLEI_ENABLED_TEMPLATES.length, 3);
    assert.deepEqual(NUCLEI_ENABLED_TEMPLATES.map((t) => t.label), ["Missing security headers", "Technology detection", "OPTIONS method"]);
    assert.equal(NUCLEI_DISABLED_TEMPLATES.length, 4);
    assert.ok(NUCLEI_DISABLED_TEMPLATES.every((t) => t.file.startsWith("ssl/")));
    assert.equal(NUCLEI_VERSION, "3.11.1"); assert.equal(NUCLEI_TEMPLATES_RELEASE, "v10.5.1");
    assert.ok(/does not honour the configured egress proxy/.test(NUCLEI_TLS_DISABLED_REASON));
    assert.ok(NUCLEI_DESCRIPTOR.restrictions.some((r) => /fail-closed/.test(r)) && NUCLEI_DESCRIPTOR.restrictions.some((r) => /-omit-raw/.test(r)) && NUCLEI_DESCRIPTOR.restrictions.some((r) => /Interactsh/.test(r)) && NUCLEI_DESCRIPTOR.restrictions.some((r) => /unsigned/.test(r)) && NUCLEI_DESCRIPTOR.restrictions.some((r) => /Off-origin/.test(r)) && NUCLEI_DESCRIPTOR.restrictions.some((r) => /15 minutes/.test(r)));
  });
  it("carries the zero-results warning verbatim", () => {
    assert.equal(NUCLEI_ZERO_WARNING, "Zero findings do not mean the API is secure. The scanner may not have observed a target response, and only the approved enabled template set is evaluated.");
    assert.ok(NUCLEI_DESCRIPTOR.warnings.includes(NUCLEI_ZERO_WARNING));
  });
  it("describes the seeded api-passive config, capping the shown duration at 15 min", () => {
    const rows = describeNucleiConfig({ max_duration_minutes: 60, mode: "passive", spec_source: "asset_attribute", max_requests_per_second: 5 });
    assert.deepEqual(rows.map((r) => [r.label, r.value]), [
      ["Mode", "Passive"], ["Template set", "baseline-headers (3 templates)"], ["Request rate", "5 / s"], ["Request timeout", "5 s"], ["Finding cap", "100"], ["Spec source", "asset_attribute"], ["Maximum duration", "15 min"],
    ]);
    assert.ok(rows[6].note.includes("profile says 60 min"));
    assert.equal(describeNucleiConfig({ max_duration_minutes: 10 })[6].value, "10 min");
  });
});

describe("authorization gating and submission", () => {
  const a = asset("web_application", "https://shop.example.com/");
  it("blocks on role, project, asset, profile, denied decision and acknowledgement; ready when all hold", () => {
    assert.ok(submissionBlockers({ projectId: null, asset: null, profile: null, approved: null, acknowledged: false, canSubmit: false }).length >= 5);
    assert.deepEqual(submissionBlockers({ projectId: "p", asset: a, profile: WEB, approved: false, acknowledged: true, canSubmit: true }), ["The backend has not approved this asset for the module."]);
    assert.deepEqual(submissionBlockers({ projectId: "p", asset: a, profile: WEB, approved: true, acknowledged: false, canSubmit: true }), ["Acknowledge the scope and safety warnings."]);
    assert.deepEqual(submissionBlockers({ projectId: "p", asset: a, profile: WEB, approved: true, acknowledged: true, canSubmit: true }), []);
    assert.deepEqual(submissionBlockers({ projectId: "p", asset: a, profile: WEB, approved: true, acknowledged: true, canSubmit: false }), ["Your role cannot queue assessments (analyst or administrator required)."]);
  });
  it("sends exactly {asset_id, profile_id} — no overrides, no scanner options", () => {
    assert.deepEqual(submissionBody(a, WEB), { asset_id: "https://shop.example.com/", profile_id: "web" });
    assert.deepEqual(Object.keys(submissionBody(asset("api", "u", "a1"), API)), ["asset_id", "profile_id"]);
  });
  it("decision objects carry approved/denied as the server says", () => {
    assert.equal(decision(true).approved, true); assert.equal(decision(false).reason, "asset_excluded");
  });
});

describe("findings and audit visibility", () => {
  it("findings navigation uses project + asset + scanner and never a scan_job_id", () => {
    const f = findingsFilter(NUCLEI_DESCRIPTOR, "p1", "a1");
    assert.deepEqual(f, { project_id: "p1", asset_id: "a1", scanner: "nuclei-api" });
    assert.ok(!("scan_job_id" in f));
  });
  it("run summary is admin-only, mirroring GET /audit-events", () => {
    assert.equal(canViewRunSummary({ role: "admin" }), true);
    assert.equal(canViewRunSummary({ role: "analyst" }), false);
    assert.equal(canViewRunSummary({ role: "viewer" }), false);
    assert.equal(canViewRunSummary(null), false);
  });
  const ev = (event_type: string, metadata: Record<string, unknown>, detail = "d") =>
    ({ id: event_type, occurred_at: "2026-11-12T10:00:00Z", event_type, actor_type: "worker", actor_id: null, worker_id: "w", project_id: "p", scan_job_id: "j", asset_id: "a", outcome: "success", detail, metadata });
  it("extracts ZAP run facts from execution.completed", () => {
    const s = runSummary(ZAP_DESCRIPTOR, [ev("scan_job.queued", {}), ev("execution.completed", { urls_found: 12, alerts_total: 9, alerts_kept: 7, dropped_out_of_scope: 1, dropped_false_positive: 1, dropped_duplicate: 0, alerts_truncated: false, zap_version: "2.17.0", finding_count: 7 })]);
    assert.equal(s?.outcome, "completed");
    assert.deepEqual(s?.facts.slice(0, 3), [{ label: "URLs found by the spider", value: "12" }, { label: "Alerts returned", value: "9" }, { label: "Alerts kept", value: "7" }]);
    assert.equal(s?.targetResponseObserved, null);
  });
  it("Nuclei: target_response_observed=false is surfaced, never turned into 'clean'", () => {
    const s = runSummary(NUCLEI_DESCRIPTOR, [ev("execution.completed", { records_valid: 0, target_response_observed: false, template_set: "baseline-headers", finding_count: 0 })]);
    assert.equal(s?.targetResponseObserved, false);
    assert.ok(s?.facts.some((f) => f.label === "Target response observed" && f.value === "no"));
    assert.equal(runSummary(NUCLEI_DESCRIPTOR, [ev("scan_job.cancelled", {})]), null);
    assert.equal(runSummary(NUCLEI_DESCRIPTOR, [ev("execution.failed", { error_category: "adapter_unavailable" }, "scanner egress proxy is not configured")])?.outcome, "failed");
  });
});

describe("private-target pre-warning (heuristic; worker authoritative)", () => {
  it("flags loopback, RFC1918, CGNAT, link-local, internal suffixes and single-label hosts; passes public hosts", () => {
    for (const u of ["http://localhost:8080/", "https://10.1.2.3/", "https://172.20.0.5/", "https://192.168.1.1/", "http://100.64.0.1/", "http://169.254.169.254/", "https://app.corp/", "https://intranet/", "http://[::1]/", "https://[fd00::1]/"]) assert.ok(privateTargetWarning(u), u);
    for (const u of ["https://shop.example.com/app", "https://8.8.8.8/", "https://api.example.org:8443/v2"]) assert.equal(privateTargetWarning(u), null, u);
    assert.equal(privateTargetWarning("not a url"), null);
    assert.ok(privateTargetWarning("http://localhost/")!.includes("worker will refuse"));
  });
});

describe("Day 28: submission blocked for unavailable scanners", () => {
  it("names the reason before any request", () => {
    const planned = profile({ id: "mdyn", key: "mobile-dynamic", module: "mobile", scanner_adapter: "mobsf-dynamic", adapter_implemented: false });
    const blockers = submissionBlockers({ projectId: "p", asset: null, profile: planned, approved: null, acknowledged: true, canSubmit: true });
    assert.ok(blockers.some((b) => /not available in this release/.test(b)));
  });
});
