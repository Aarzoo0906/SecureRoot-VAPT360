/**
 * User → project overview services: `fetch` is replaced with a recorder (the
 * platform.test.ts pattern), so URL, method and auth of every call are
 * asserted without a server while the real `request()` runs.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string> };
const calls: Recorded[] = [];
let nextResponse: { status: number; body?: unknown } = { status: 200, body: {} };
const realFetch = globalThis.fetch;

const fakeFetch: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), method: init?.method ?? "GET", headers: (init?.headers as Record<string, string>) ?? {} });
  const { status, body } = nextResponse;
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
};

const { ApiError, tokenStore } = await import("./api.ts");
const { getOrganizationUserProjects } = await import("./organization.ts");
const { getPlatformUserProjects } = await import("./platform.ts");

const API = "http://127.0.0.1:8000/api/v1";
const USER_ID = "11111111-1111-4111-8111-111111111111";
const ACCESS = {
  user_id: USER_ID, email: "ana@acme.test", full_name: "Ana Analyst", account_role: "analyst", is_active: true,
  organization_id: "22222222-2222-4222-8222-222222222222", organization_name: "Acme", organization_wide_access: false,
  organization_project_count: 3,
  assignments: [{
    project_id: "33333333-3333-4333-8333-333333333333", project_name: "Web", project_code: "WEB-01", project_status: "active",
    organization_id: "22222222-2222-4222-8222-222222222222", organization_name: "Acme", project_role: "analyst",
    effective_role: "analyst", origin: "manual", assigned_at: "2026-11-20T10:00:00Z",
  }],
};

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("user project overview services", () => {
  it("organisation scope: GET /organization/users/{id}/projects with the bearer token", async () => {
    nextResponse = { status: 200, body: ACCESS };
    const result = await getOrganizationUserProjects(USER_ID);
    assert.deepEqual(result, ACCESS);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `${API}/organization/users/${USER_ID}/projects`);
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
  });

  it("platform scope: GET /platform/users/{id}/projects; names and codes arrive as null", async () => {
    const PLATFORM = { ...ACCESS, assignments: ACCESS.assignments.map((a) => ({ ...a, project_name: null, project_code: null })) };
    nextResponse = { status: 200, body: PLATFORM };
    const result = await getPlatformUserProjects(USER_ID);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `${API}/platform/users/${USER_ID}/projects`);
    assert.equal(result.assignments[0].project_name, null);
    assert.equal(result.assignments[0].project_code, null);
  });

  it("encodes the user id in the path", async () => {
    nextResponse = { status: 200, body: ACCESS };
    await getOrganizationUserProjects("a/b c");
    await getPlatformUserProjects("a/b c");
    assert.equal(calls[0].url, `${API}/organization/users/a%2Fb%20c/projects`);
    assert.equal(calls[1].url, `${API}/platform/users/a%2Fb%20c/projects`);
  });

  it("surfaces 404 and 500 as ApiError with the status", async () => {
    nextResponse = { status: 404, body: { detail: "User not found" } };
    await assert.rejects(getOrganizationUserProjects(USER_ID), (err: unknown) => err instanceof ApiError && err.status === 404);
    nextResponse = { status: 500, body: { detail: "Internal Server Error" } };
    await assert.rejects(getPlatformUserProjects(USER_ID), (err: unknown) => err instanceof ApiError && err.status === 500);
  });
});
