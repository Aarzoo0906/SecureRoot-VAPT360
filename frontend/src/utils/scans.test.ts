import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { assetsForProfile, canCancel, configSummary, durationBetween, isTerminal, jobDuration, jobStatusLabel, moduleLabel, parseNotAuthorized, profilesForAsset, scanJobErrorMessage } from "./scans.ts";
import { ACTIVE_SCAN_MODULES } from "../services/assets.ts";

const web = { id: "w", key: "web-passive", name: "Web", description: null, module: "web" as const, scanner_adapter: "zap-baseline", adapter_implemented: true, supported_asset_types: ["domain", "web_application"], config: { mode: "passive", max_depth: 3, max_duration_minutes: 60 }, is_enabled: true, created_at: "", updated_at: "" };
const net = { ...web, id: "n", key: "network-discovery", module: "network" as const, supported_asset_types: ["domain", "ip_address", "network_range", "host"], config: { port_set: "top-100", regions: [], max_duration_minutes: 30 } };
const disabled = { ...net, id: "d", is_enabled: false };
const asset = (type: string, id = type) => ({ id, project_id: "p", name: id, asset_type: type as never, target: "t", description: null, attributes: {}, is_in_scope: false, created_at: "", updated_at: "" });
const job = (over: Partial<Record<string, unknown>> = {}) => ({ id: "j", project_id: "p", asset_id: "a", profile_id: "w", module: "web" as const, scanner: "zap-baseline", status: "queued" as const, config: {}, requested_by_id: "u1", authorization_id: null, scope_approval_id: null, queue_reference: null, worker_id: null, queued_at: null, started_at: null, finished_at: null, cancelled_at: null, cancelled_by_id: null, error_message: null, created_at: "", updated_at: "", ...over });

describe("status helpers", () => {
  it("labels map to the existing badge statuses and terminal detection", () => {
    assert.deepEqual(Object.values(jobStatusLabel), ["Queued", "Running", "Completed", "Failed", "Cancelled"]);
    assert.ok(!isTerminal("queued") && !isTerminal("running") && isTerminal("completed") && isTerminal("failed") && isTerminal("cancelled"));
  });
  it("cancel is only for queued jobs, by the requester or an admin", () => {
    assert.ok(canCancel(job(), { id: "u1", role: "analyst" }));
    assert.ok(canCancel(job(), { id: "other", role: "admin" }));
    assert.ok(!canCancel(job(), { id: "other", role: "analyst" }));
    assert.ok(canCancel(job({ status: "running" }), { id: "u1", role: "admin" }));            // final sprint Day 1: running jobs get a cancel request
    assert.ok(!canCancel(job({ status: "running", cancel_requested_at: "2026-11-17T09:00:00Z" }), { id: "u1", role: "admin" }));
    assert.ok(!canCancel(job({ status: "completed" }), { id: "u1", role: "admin" }));
    assert.ok(!canCancel(job(), null));
    // Viewers never cancel, even a job recorded under their id (they cannot queue one; the server refuses).
    assert.ok(!canCancel(job(), { id: "u1", role: "viewer" }));
    assert.ok(!canCancel(job(), { id: "u1", role: "super_admin" }));
  });
});

describe("durations", () => {
  it("formats seconds, minutes and hours; null when missing or reversed", () => {
    assert.equal(durationBetween("2026-11-12T10:00:00Z", "2026-11-12T10:00:42Z"), "42s");
    assert.equal(durationBetween("2026-11-12T10:00:00Z", "2026-11-12T10:03:05Z"), "3m 5s");
    assert.equal(durationBetween("2026-11-12T10:00:00Z", "2026-11-12T12:30:00Z"), "2h 30m");
    assert.equal(durationBetween(null, "2026-11-12T10:00:00Z"), null);
    assert.equal(durationBetween("2026-11-12T11:00:00Z", "2026-11-12T10:00:00Z"), null);
  });
  it("jobDuration uses now for running jobs and finished_at otherwise", () => {
    assert.equal(jobDuration(job({ status: "running", started_at: "2026-11-12T10:00:00Z" }), new Date("2026-11-12T10:01:00Z")), "1m");
    assert.equal(jobDuration(job({ status: "completed", started_at: "2026-11-12T10:00:00Z", finished_at: "2026-11-12T10:00:10Z" })), "10s");
    assert.equal(jobDuration(job()), null);
  });
});

describe("profile/asset matching uses the backend list only", () => {
  it("profilesForAsset", () => {
    assert.deepEqual(profilesForAsset([web, net, disabled], asset("domain")).map((p) => p.id), ["w", "n"]);
    assert.deepEqual(profilesForAsset([web, net], asset("ip_address")).map((p) => p.id), ["n"]);
    // A historical (retired) cloud asset the API may still return matches no active profile.
    assert.deepEqual(profilesForAsset([web, net], asset("cloud_account")), []);
    assert.deepEqual(profilesForAsset([web, net], null), []);
  });
  it("assetsForProfile", () => {
    const assets = [asset("domain"), asset("ip_address"), asset("api")];
    assert.deepEqual(assetsForProfile(assets, web).map((a) => a.id), ["domain"]);
    assert.deepEqual(assetsForProfile(assets, net).map((a) => a.id), ["domain", "ip_address"]);
    assert.equal(assetsForProfile(assets, null).length, 3);
  });
  it("configSummary lists exposed keys and puts max duration last", () => {
    assert.deepEqual(configSummary(net.config), ["port set: top-100", "regions: none", "max duration: 30 min"]);
  });
});

describe("errors", () => {
  it("parses the not-authorized 409 and maps messages", () => {
    assert.deepEqual(parseNotAuthorized("Scan not authorized (not_in_scope): asset is not part of the approved scope revision"), { reason: "not_in_scope", detail: "asset is not part of the approved scope revision" });
    assert.equal(parseNotAuthorized("something else"), null);
    assert.match(scanJobErrorMessage(409, "Scan not authorized (asset_excluded): excluded", "create"), /not authorized \(asset excluded\)/);
    assert.match(scanJobErrorMessage(409, "Only queued jobs can be cancelled (job is 'running')", "cancel"), /Only queued jobs/);
    assert.match(scanJobErrorMessage(403, null, "cancel"), /queued this job/);
    assert.match(scanJobErrorMessage(503, null, "create"), /could not be queued/);
    assert.ok(!scanJobErrorMessage(500, "psycopg", "create").includes("psycopg"));
    for (const s of [400, 401, 404, 422, null]) assert.ok(scanJobErrorMessage(s, null, "create").length > 10);
  });
});

describe("Day 28: unimplemented scanners are never offered", () => {
  it("profilesForAsset drops profiles whose adapter is not implemented", () => {
    const mobsf = { ...web, id: "m", key: "mobile-static", module: "mobile" as const, scanner_adapter: "mobsf-static", adapter_implemented: false, supported_asset_types: ["mobile_application"] };
    // A historical profile of a retired cloud module is never offered either.
    const retired = { ...web, id: "p", key: "public-cloud-cis-l1", module: "public_cloud" as const, scanner_adapter: "prowler", adapter_implemented: false, supported_asset_types: ["cloud_account"] };
    assert.deepEqual(profilesForAsset([mobsf], asset("mobile_application")), []);
    assert.deepEqual(profilesForAsset([retired, web], asset("cloud_account")), []);
    assert.deepEqual(profilesForAsset([mobsf, web], asset("domain")).map((p) => p.id), ["w"]);
  });
});

describe("four assessment modules; cloud modules retired", () => {
  it("only the four active modules are selectable and historical modules still have labels", () => {
    assert.deepEqual([...ACTIVE_SCAN_MODULES], ["web", "api", "mobile", "network"]);
    assert.deepEqual(ACTIVE_SCAN_MODULES.map((m) => moduleLabel[m]), ["Web Security", "API Security", "Mobile Security", "Network Security"]);
    assert.equal(moduleLabel.public_cloud, "Public cloud (retired)");
    assert.equal(moduleLabel.private_cloud, "Private cloud (retired)");
  });
});
