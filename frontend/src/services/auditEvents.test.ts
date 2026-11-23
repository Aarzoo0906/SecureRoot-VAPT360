import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

const calls: { url: string; method: string; headers: Record<string, string> }[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: [] };
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {} });
  const { status, body } = nextResponse;
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};
const { ApiError, tokenStore } = await import("./api.ts");
const audit = await import("./auditEvents.ts");
const B = "http://127.0.0.1:8000/api/v1";
const EVENT = { id: "e1", occurred_at: "2026-11-12T10:00:00Z", event_type: "execution.completed", actor_type: "worker", actor_id: null, worker_id: "w1", project_id: "p1", scan_job_id: "j1", asset_id: "a1", outcome: "success", detail: "execution completed with 0 finding(s)", metadata: { hosts_total: 1, hosts_up: 1, hosts_down: 0, open_ports: 2, services_identified: 2 } };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("tok"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("audit events service (admin-only endpoint)", () => {
  it("GETs /audit-events with job/project/type filters and the bearer token", async () => {
    nextResponse = { status: 200, body: [EVENT] };
    assert.deepEqual(await audit.listAuditEvents({ scan_job_id: "j1", event_type: "execution.completed", limit: 100 }), [EVENT]);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `${B}/audit-events?scan_job_id=j1&event_type=execution.completed&limit=100`);
    assert.equal(calls[0].headers.Authorization, "Bearer tok");
    await audit.listAuditEvents({ project_id: "p1", offset: 50 });
    assert.equal(calls[1].url, `${B}/audit-events?project_id=p1&offset=50`);
  });
  it("surfaces 403 for non-admin roles as an ApiError (no fallback data)", async () => {
    nextResponse = { status: 403, body: { detail: "Admin role required" } };
    await assert.rejects(audit.listAuditEvents({ scan_job_id: "j1" }), (e: unknown) => e instanceof ApiError && e.status === 403 && e.detail === "Admin role required");
  });
});

describe("network assessment submission handling", () => {
  it("maps 403 and 409 create responses to honest messages", async () => {
    const { scanJobErrorMessage } = await import("../utils/scans.ts");
    assert.match(scanJobErrorMessage(403, "Analyst or admin role required", "create"), /permission to queue/);
    assert.match(scanJobErrorMessage(409, "Scan not authorized (asset_excluded): explicitly excluded: production", "create"), /not authorized \(asset excluded\): explicitly excluded: production/);
    assert.match(scanJobErrorMessage(422, "asset type network_range is not supported by profile", "create"), /network_range/);
    assert.match(scanJobErrorMessage(null, null, "create"), /Could not reach/);
  });
});
