import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Asset } from "../services/assets.ts";
import {
  INVENTORY_LIMITATION, NETWORK_ASSET_TYPES, NMAP_FIXED_RESTRICTIONS, RANGE_SCOPE_WARNING,
  checkRange, describeNmapConfig, executionSummary, isNetworkAsset, isNmapJob, networkAssets, nmapProfiles, rangeWarning,
} from "./network.ts";

const asset = (asset_type: Asset["asset_type"], target: string): Asset =>
  ({ id: target, project_id: "p", name: target, asset_type, target, description: null, attributes: {}, is_in_scope: false, created_at: "", updated_at: "" } as unknown as Asset);
const profile = (over: Record<string, unknown>) =>
  ({ id: "x", key: "k", name: "n", description: null, module: "network", scanner_adapter: "nmap-discovery", adapter_implemented: true, supported_asset_types: ["domain", "ip_address", "network_range"], config: {}, is_enabled: true, created_at: "", updated_at: "", ...over }) as never;

describe("network asset selection", () => {
  it("lists only registrable types the adapter accepts and never `host`", () => {
    assert.deepEqual([...NETWORK_ASSET_TYPES], ["domain", "ip_address", "network_range"]);
    const all = [asset("domain", "a.example.com"), asset("ip_address", "10.0.0.1"), asset("network_range", "10.0.0.0/24"), asset("web_application", "https://x"), asset("api", "https://api"), asset("mobile_application", "com.example.app")];
    assert.deepEqual(networkAssets(all).map((a) => a.asset_type), ["domain", "ip_address", "network_range"]);
    assert.equal(isNetworkAsset({ asset_type: "host" as never }), false);
  });
});

describe("profile compatibility", () => {
  it("offers enabled network profiles whose server-reported types include the asset type", () => {
    const ps = [
      profile({ id: "net" }),
      profile({ id: "net-ip-only", supported_asset_types: ["ip_address"] }),
      profile({ id: "disabled", is_enabled: false }),
      profile({ id: "web", module: "web", supported_asset_types: ["web_application"] }),
    ];
    assert.deepEqual(nmapProfiles(ps, "domain").map((p) => p.id), ["net"]);
    assert.deepEqual(nmapProfiles(ps, "ip_address").map((p) => p.id), ["net", "net-ip-only"]);
    assert.deepEqual(nmapProfiles(ps).map((p) => p.id), ["net", "net-ip-only"]);
  });
  it("identifies nmap jobs by module or scanner", () => {
    assert.equal(isNmapJob({ module: "network", scanner: "nmap-discovery" }), true);
    assert.equal(isNmapJob({ module: "web", scanner: "zap-baseline" }), false);
  });
});

describe("network range validation helper", () => {
  it("parses prefix and size and flags ranges over the backend caps", () => {
    assert.deepEqual(checkRange("10.0.0.0/24"), { version: 4, prefix: 24, addresses: 256, tooLarge: false });
    assert.deepEqual(checkRange("10.0.0.0/16"), { version: 4, prefix: 16, addresses: 65536, tooLarge: true });
    assert.deepEqual(checkRange("2001:db8::/120"), { version: 6, prefix: 120, addresses: 256, tooLarge: false });
    assert.equal(checkRange("2001:db8::/64").tooLarge, true);
    assert.equal(checkRange("2001:db8::/64").addresses, null);
    assert.deepEqual(checkRange("garbage"), { version: null, prefix: null, addresses: null, tooLarge: false });
  });
  it("warns only for oversized network ranges and never claims enforcement", () => {
    assert.equal(rangeWarning(asset("network_range", "10.0.0.0/24")), null);
    assert.equal(rangeWarning(asset("ip_address", "10.0.0.1")), null);
    const w = rangeWarning(asset("network_range", "10.0.0.0/20"));
    assert.ok(w && w.includes("/24 maximum") && w.includes("worker will refuse"));
  });
  it("carries the verbatim scope-limitation wording", () => {
    assert.ok(RANGE_SCOPE_WARNING.startsWith("Network-range authorization is currently evaluated at the asset level."));
    assert.ok(RANGE_SCOPE_WARNING.includes("may not be excluded by the current Nmap execution configuration"));
  });
});

describe("nmap configuration presentation", () => {
  it("translates the seeded profile config without inventing options", () => {
    const rows = describeNmapConfig({ max_duration_minutes: 60, port_set: "top-100", timing: "polite", host_discovery: true, service_detection: false });
    assert.deepEqual(rows.map((r) => [r.label, r.value]), [
      ["Ports", "Top 100 TCP ports"], ["Timing", "Polite"], ["Host discovery", "On"], ["Service detection", "Off"], ["Maximum duration", "60 min"],
    ]);
    assert.ok(rows[1].note.includes("-T2") && rows[1].note.includes("50 packets"));
    assert.ok(rows[4].note.includes("--host-timeout 3600s"));
  });
  it("shows custom ports, normal timing, -Pn and light -sV when configured", () => {
    const rows = describeNmapConfig({ port_set: "custom", ports: "22,80,443", timing: "normal", host_discovery: false, service_detection: true, max_duration_minutes: 30 });
    assert.equal(rows[0].value, "22,80,443");
    assert.ok(rows[1].note.includes("-T3") && rows[1].note.includes("200 packets"));
    assert.ok(rows[2].note.includes("-Pn"));
    assert.ok(rows[3].note.includes("--version-intensity 2"));
    assert.ok(rows[4].note.includes("1800s"));
  });
  it("keeps unknown keys verbatim and never offers free-form arguments", () => {
    const rows = describeNmapConfig({ port_set: "top-1000", extra: "x" });
    assert.equal(rows[0].value, "Top 1000 TCP ports");
    assert.deepEqual(rows.at(-1), { label: "extra", value: "x", note: "additional profile key (shown as stored)" });
    assert.ok(NMAP_FIXED_RESTRICTIONS.some((r) => r.includes("-sT")) && NMAP_FIXED_RESTRICTIONS.some((r) => r.includes("--script")));
  });
});

describe("execution summary from audit events (admin-only data)", () => {
  const ev = (event_type: string, metadata: Record<string, unknown>, detail = "d") =>
    ({ id: event_type, occurred_at: "2026-11-12T10:00:00Z", event_type, actor_type: "worker", actor_id: null, worker_id: "w", project_id: "p", scan_job_id: "j", asset_id: "a", outcome: "success", detail, metadata });
  it("extracts the five counters from execution.completed", () => {
    const s = executionSummary([ev("scan_job.queued", {}), ev("execution.completed", { hosts_total: 3, hosts_up: 2, hosts_down: 1, open_ports: 5, services_identified: 4, scanner_version: "7.95", duration_seconds: 12.5, finding_count: 1 })]);
    assert.equal(s?.outcome, "completed");
    assert.deepEqual(s?.counters, { hosts_total: 3, hosts_up: 2, hosts_down: 1, open_ports: 5, services_identified: 4 });
    assert.equal(s?.scannerVersion, "7.95"); assert.equal(s?.durationSeconds, 12.5); assert.equal(s?.findingCount, 1);
  });
  it("reports failures and timeouts without counters, and null when nothing executed", () => {
    assert.equal(executionSummary([ev("scan_job.queued", {}), ev("scan_job.cancelled", {})]), null);
    const f = executionSummary([ev("execution.failed", { error_category: "unsupported_target" }, "network range larger than /24 is not permitted")]);
    assert.equal(f?.outcome, "failed"); assert.equal(f?.counters, null); assert.ok(f?.detail.includes("/24"));
    assert.equal(executionSummary([ev("execution.timed_out", {})])?.outcome, "timed_out");
  });
  it("never infers inventory: partial counters yield no counters", () => {
    assert.equal(executionSummary([ev("execution.completed", { hosts_total: 3 })])?.counters, null);
    assert.ok(INVENTORY_LIMITATION.startsWith("Detailed host and port inventory is not currently retained"));
  });
});
