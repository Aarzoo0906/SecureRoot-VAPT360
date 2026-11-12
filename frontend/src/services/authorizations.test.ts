import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: [] };
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {},
    body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined });
  const { status, body } = nextResponse;
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const svc = await import("./authorizations.ts");

const PROJECT = "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d";
const AUTH = { id: "7c0d1e2f-3a4b-4c5d-8e9f-0a1b2c3d4e5f", project_id: PROJECT, reference: "SOW-1", authorized_party: "Acme", authorized_by_name: "J. Doe",
  valid_from: "2026-11-01T00:00:00Z", valid_until: "2026-12-01T00:00:00Z", document_reference: null, status: "active", effective_status: "active",
  created_by_id: null, revoked_at: null, revoked_by_id: null, revoke_reason: null, current_approval_id: null, current_approval_version: null,
  created_at: "2026-11-01T00:00:00Z", updated_at: "2026-11-01T00:00:00Z" };
const B = "http://127.0.0.1:8000/api/v1";

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("tok"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("authorizations service", () => {
  it("lists with status filter, limit and Bearer header", async () => {
    nextResponse = { status: 200, body: [AUTH] };
    assert.deepEqual(await svc.listProjectAuthorizations(PROJECT, { limit: 200, status: "active" }), [AUTH]);
    assert.equal(calls[0].url, `${B}/projects/${PROJECT}/authorizations?limit=200&status=active`);
    assert.equal(calls[0].headers.Authorization, "Bearer tok");
    await svc.listProjectAuthorizations(PROJECT, { status: "" });
    assert.equal(calls[1].url, `${B}/projects/${PROJECT}/authorizations`);   // empty filter dropped
  });

  it("gets, creates (under the project), updates and revokes", async () => {
    nextResponse = { status: 200, body: AUTH };
    await svc.getAuthorization(AUTH.id);
    assert.equal(calls[0].url, `${B}/authorizations/${AUTH.id}`);
    nextResponse = { status: 201, body: AUTH };
    await svc.createAuthorization(PROJECT, { reference: "SOW-1", authorized_party: "Acme", authorized_by_name: "J. Doe", valid_from: "2026-11-01T00:00:00.000Z", valid_until: "2026-12-01T00:00:00.000Z", status: "draft" });
    assert.equal(calls[1].method, "POST"); assert.equal(calls[1].url, `${B}/projects/${PROJECT}/authorizations`);
    assert.ok(!("project_id" in (calls[1].body as object)));
    nextResponse = { status: 200, body: AUTH };
    await svc.updateAuthorization(AUTH.id, { authorized_party: "Acme Ltd", document_reference: null });
    assert.equal(calls[2].method, "PATCH"); assert.deepEqual(calls[2].body, { authorized_party: "Acme Ltd", document_reference: null });
    await svc.revokeAuthorization(AUTH.id, { reason: "Client withdrew consent" });
    assert.equal(calls[3].method, "POST"); assert.equal(calls[3].url, `${B}/authorizations/${AUTH.id}/revoke`); assert.deepEqual(calls[3].body, { reason: "Client withdrew consent" });
  });

  it("scope: list, add (excluded with reason), remove (204)", async () => {
    nextResponse = { status: 200, body: [] };
    await svc.listScopeEntries(AUTH.id);
    assert.equal(calls[0].url, `${B}/authorizations/${AUTH.id}/scope`);
    nextResponse = { status: 201, body: { id: "e1" } };
    await svc.addScopeEntry(AUTH.id, { asset_id: "a1", decision: "excluded", reason: "prod db" });
    assert.equal(calls[1].method, "POST"); assert.deepEqual(calls[1].body, { asset_id: "a1", decision: "excluded", reason: "prod db" });
    nextResponse = { status: 204 };
    assert.equal(await svc.removeScopeEntry(AUTH.id, "e/1"), undefined);
    assert.equal(calls[2].method, "DELETE"); assert.equal(calls[2].url, `${B}/authorizations/${AUTH.id}/scope/e%2F1`);
  });

  it("approve sends no body; approvals are listed", async () => {
    nextResponse = { status: 201, body: { id: "ap1", version: 1, is_current: true, entries_snapshot: [] } };
    const ap = await svc.approveScope(AUTH.id);
    assert.equal(ap.version, 1);
    assert.equal(calls[0].method, "POST"); assert.equal(calls[0].url, `${B}/authorizations/${AUTH.id}/approve`);
    assert.equal(calls[0].body, undefined); assert.equal(calls[0].headers["Content-Type"], undefined);
    nextResponse = { status: 200, body: [] };
    await svc.listApprovals(AUTH.id);
    assert.equal(calls[1].url, `${B}/authorizations/${AUTH.id}/approvals`);
  });

  it("propagates 403, 409 and 422 as ApiError", async () => {
    nextResponse = { status: 403, body: { detail: "Insufficient permissions" } };
    await assert.rejects(svc.approveScope(AUTH.id), (e: unknown) => e instanceof ApiError && e.status === 403);
    nextResponse = { status: 409, body: { detail: "Scope has no entries; add at least one before approving" } };
    await assert.rejects(svc.approveScope(AUTH.id), (e: unknown) => e instanceof ApiError && e.status === 409 && /no entries/.test(e.detail ?? ""));
    nextResponse = { status: 422, body: { detail: [{ loc: ["body", "valid_from"], msg: "Input should have timezone info", type: "timezone_aware" }] } };
    await assert.rejects(svc.createAuthorization(PROJECT, { reference: "x", authorized_party: "y", authorized_by_name: "z", valid_from: "2026-11-01T00:00", valid_until: "2026-12-01T00:00" }),
      (e: unknown) => e instanceof ApiError && e.isValidation && e.fieldErrors.valid_from === "Input should have timezone info");
  });
});
