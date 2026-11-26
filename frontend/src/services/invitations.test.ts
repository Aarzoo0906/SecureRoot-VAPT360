/**
 * Invitation management services (organisation and platform scope): `fetch`
 * is replaced with a recorder (the clients.test.ts pattern), so URL, query,
 * method and body of every call are asserted while the real `request()` runs.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; body: unknown };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: [] };
const realFetch = globalThis.fetch;

const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({
    url: String(input), method: init?.method ?? "GET",
    headers: (init?.headers as Record<string, string>) ?? {},
    body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
  });
  const { status, body } = nextResponse;
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const { resendInvitation } = await import("./organization.ts");
const { listPlatformInvitations, resendPlatformInvitation, revokePlatformInvitation } = await import("./platform.ts");

const API = "http://127.0.0.1:8000/api/v1";
const INV = {
  id: "11111111-1111-4111-8111-111111111111", organization_id: "22222222-2222-4222-8222-222222222222",
  email: "new@acme.test", role: "admin", created_at: "2026-11-24T12:00:00Z", expires_at: "2026-11-27T12:00:00Z",
  accepted_at: null, revoked_at: null, status: "open",
};
const CREATED = { invitation: INV, emailed: true, dev_invite_url: null };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("organisation invitation resend", () => {
  it("POSTs to /organization/invitations/{id}/resend with no body", async () => {
    nextResponse = { status: 200, body: CREATED };
    const result = await resendInvitation(INV.id);
    assert.deepEqual(result, CREATED);
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, `${API}/organization/invitations/${INV.id}/resend`);
    assert.equal(calls[0].body, undefined);
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
  });

  it("encodes the id in the path", async () => {
    nextResponse = { status: 200, body: CREATED };
    await resendInvitation("a/b");
    assert.equal(calls[0].url, `${API}/organization/invitations/a%2Fb/resend`);
  });

  it("surfaces a 409 with the server's detail and a 429 as an ApiError", async () => {
    nextResponse = { status: 409, body: { detail: "The invitation was already accepted" } };
    await assert.rejects(resendInvitation(INV.id), (err: unknown) => {
      assert.ok(err instanceof ApiError);
      assert.equal(err.status, 409);
      assert.equal(err.detail, "The invitation was already accepted");
      return true;
    });
    nextResponse = { status: 429, body: { detail: "Too many requests; try again later." } };
    await assert.rejects(resendInvitation(INV.id), (err: unknown) => err instanceof ApiError && err.status === 429);
  });
});

describe("platform invitations", () => {
  it("lists without a query string when no filters are given", async () => {
    const row = { ...INV, organization_name: "Acme", organization_slug: "acme", invited_by_email: "op@example.test" };
    nextResponse = { status: 200, body: [row] };
    assert.deepEqual(await listPlatformInvitations(), [row]);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `${API}/platform/invitations`);
  });

  it("sends organisation and status filters as query parameters", async () => {
    nextResponse = { status: 200, body: [] };
    await listPlatformInvitations({ organization_id: INV.organization_id, status: "expired" });
    assert.equal(calls[0].url, `${API}/platform/invitations?organization_id=${INV.organization_id}&status=expired`);
  });

  it("resends and revokes with POST on the platform routes", async () => {
    nextResponse = { status: 200, body: CREATED };
    await resendPlatformInvitation(INV.id);
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, `${API}/platform/invitations/${INV.id}/resend`);
    nextResponse = { status: 200, body: { ...INV, status: "revoked", revoked_at: "2026-11-25T00:00:00Z" } };
    const revoked = await revokePlatformInvitation(INV.id);
    assert.equal(revoked.status, "revoked");
    assert.equal(calls[1].method, "POST");
    assert.equal(calls[1].url, `${API}/platform/invitations/${INV.id}/revoke`);
  });

  it("surfaces a 403 for non-super-admins", async () => {
    nextResponse = { status: 403, body: { detail: "Super Admin only" } };
    await assert.rejects(listPlatformInvitations(), (err: unknown) => err instanceof ApiError && err.status === 403);
  });
});
