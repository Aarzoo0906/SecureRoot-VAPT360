/**
 * Platform user service: `fetch` is replaced with a recorder (the clients.test.ts
 * pattern), so URL, query, method and body of every call are asserted without a
 * server while the real `request()` runs.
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
const {
  createPlatformOrganization, getPlatformOverview, getPlatformUser, inviteOrganizationAdmin, listPlatformAuditEvents, listPlatformUsers,
  setPlatformUserStatus,
} = await import("./platform.ts");

const BASE = "http://127.0.0.1:8000/api/v1/platform";
const USER = {
  id: "11111111-1111-4111-8111-111111111111", email: "admin@acme.test", full_name: "Acme Admin", role: "admin",
  is_active: true, organization_id: "22222222-2222-4222-8222-222222222222", created_at: "2026-11-20T10:00:00Z",
  updated_at: "2026-11-20T10:00:00Z", organization_name: "Acme", organization_slug: "acme", organization_status: "active",
  manageable: true, last_active_admin: false,
};

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("platform users service", () => {
  it("lists every user without a query string when no filters are given", async () => {
    nextResponse = { status: 200, body: [USER] };
    const rows = await listPlatformUsers();
    assert.deepEqual(rows, [USER]);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `${BASE}/users`);
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
  });

  it("sends filters as query parameters and drops empty ones", async () => {
    nextResponse = { status: 200, body: [] };
    await listPlatformUsers({ organization_id: USER.organization_id, role: "admin", is_active: "false", search: "acme", limit: 200, offset: 0 });
    assert.equal(calls[0].url,
      `${BASE}/users?organization_id=${USER.organization_id}&role=admin&is_active=false&search=acme&limit=200&offset=0`);
    await listPlatformUsers({ search: "", role: undefined });
    assert.equal(calls[1].url, `${BASE}/users`);
  });

  it("gets one user by id, encoded in the path", async () => {
    nextResponse = { status: 200, body: { ...USER, password_changed_at: null, invited_by_email: null, invitation_accepted_at: null } };
    await getPlatformUser(USER.id);
    assert.equal(calls[0].url, `${BASE}/users/${USER.id}`);
    await getPlatformUser("a/b");
    assert.equal(calls[1].url, `${BASE}/users/a%2Fb`);
  });

  it("changes status with PATCH and only { is_active }", async () => {
    nextResponse = { status: 200, body: { ...USER, is_active: false } };
    const updated = await setPlatformUserStatus(USER.id, false);
    assert.equal(updated.is_active, false);
    assert.equal(calls[0].method, "PATCH");
    assert.equal(calls[0].url, `${BASE}/users/${USER.id}`);
    assert.deepEqual(calls[0].body, { is_active: false });
    await setPlatformUserStatus(USER.id, true);
    assert.deepEqual(calls[1].body, { is_active: true });
  });

  it("surfaces a 409 as an ApiError with the server's detail", async () => {
    nextResponse = { status: 409, body: { detail: "This is the last active Organisation Admin" } };
    await assert.rejects(setPlatformUserStatus(USER.id, false), (err: unknown) => {
      assert.ok(err instanceof ApiError);
      assert.equal(err.status, 409);
      assert.equal(err.detail, "This is the last active Organisation Admin");
      return true;
    });
  });
});

describe("platform console service (2026-11-26)", () => {
  const ORG = "22222222-2222-4222-8222-222222222222";

  it("reads the overview", async () => {
    nextResponse = { status: 200, body: { organizations: 1 } };
    await getPlatformOverview();
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `${BASE}/overview`);
  });

  it("creates an organisation with exactly the given body", async () => {
    nextResponse = { status: 201, body: { id: ORG, name: "Acme", slug: "acme" } };
    await createPlatformOrganization({ name: "Acme", slug: "acme" });
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, `${BASE}/organizations`);
    assert.deepEqual(calls[0].body, { name: "Acme", slug: "acme" });
  });

  it("invites an Organisation Admin, sending full_name only when given", async () => {
    nextResponse = { status: 201, body: { invitation: {}, emailed: false, dev_invite_url: null } };
    await inviteOrganizationAdmin(ORG, "boss@acme.test");
    assert.equal(calls[0].url, `${BASE}/organizations/${ORG}/invitations`);
    assert.deepEqual(calls[0].body, { email: "boss@acme.test", role: "admin" });
    await inviteOrganizationAdmin(ORG, "boss@acme.test", "  Bo Boss ");
    assert.deepEqual(calls[1].body, { email: "boss@acme.test", role: "admin", full_name: "Bo Boss" });
    await inviteOrganizationAdmin(ORG, "boss@acme.test", "   ");
    assert.deepEqual(calls[2].body, { email: "boss@acme.test", role: "admin" });
  });

  it("pages platform audit events with limit and offset", async () => {
    nextResponse = { status: 200, body: [] };
    await listPlatformAuditEvents({ limit: 101, offset: 0 });
    assert.equal(calls[0].url, `${BASE}/audit-events?limit=101&offset=0`);
  });

  it("surfaces a duplicate slug as a 409", async () => {
    nextResponse = { status: 409, body: { detail: "An organisation with this slug already exists" } };
    await assert.rejects(createPlatformOrganization({ name: "Acme", slug: "acme" }), (err: unknown) => {
      assert.ok(err instanceof ApiError);
      assert.equal(err.status, 409);
      return true;
    });
  });
});
