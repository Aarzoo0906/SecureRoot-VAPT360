/**
 * Service-layer tests: `fetch` is replaced with a recorder, so every call's
 * method, URL, headers and body can be asserted without a server. The real
 * `request()` from api.ts runs (timeouts, JSON, Bearer header, error typing).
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
const { createClient, deleteClient, getClient, listClients, listClientProjects, updateClient } = await import("./clients.ts");

const CLIENT = {
  id: "3f2504e0-4f89-11d3-9a0c-0305e82c3301", name: "Acme", industry: null, contact_name: null, contact_email: null,
  website: null, phone: null, country: null, city: null, description: null, status: "active",
  notes: null, created_by_id: null, created_at: "2026-11-11T10:00:00Z", updated_at: "2026-11-11T10:00:00Z",
};

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("clients service", () => {
  it("lists with limit/offset and the Bearer header", async () => {
    nextResponse = { status: 200, body: [CLIENT] };
    const rows = await listClients({ limit: 200, offset: 0 });
    assert.deepEqual(rows, [CLIENT]);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, "http://127.0.0.1:8000/api/v1/clients?limit=200&offset=0");
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
    assert.equal(calls[0].body, undefined);
  });

  it("gets one client by id (encoded in the path)", async () => {
    nextResponse = { status: 200, body: CLIENT };
    await getClient(CLIENT.id);
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/clients/${CLIENT.id}`);
    await getClient("a/b");
    assert.equal(calls[1].url, "http://127.0.0.1:8000/api/v1/clients/a%2Fb");
  });

  it("creates with POST and a JSON body", async () => {
    nextResponse = { status: 201, body: CLIENT };
    const created = await createClient({ name: "Acme", contact_email: "x@example.com" });
    assert.equal(created.id, CLIENT.id);
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, "http://127.0.0.1:8000/api/v1/clients");
    assert.equal(calls[0].headers["Content-Type"], "application/json");
    assert.deepEqual(calls[0].body, { name: "Acme", contact_email: "x@example.com" });
  });

  it("updates with PATCH sending only the given fields, null to clear", async () => {
    nextResponse = { status: 200, body: { ...CLIENT, industry: "Retail" } };
    await updateClient(CLIENT.id, { industry: "Retail", notes: null });
    assert.equal(calls[0].method, "PATCH");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/clients/${CLIENT.id}`);
    assert.deepEqual(calls[0].body, { industry: "Retail", notes: null });
  });

  it("deletes with DELETE and resolves on 204", async () => {
    nextResponse = { status: 204 };
    assert.equal(await deleteClient(CLIENT.id), undefined);
    assert.equal(calls[0].method, "DELETE");
  });

  it("lists a client's projects", async () => {
    nextResponse = { status: 200, body: [] };
    await listClientProjects(CLIENT.id, { limit: 50 });
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/clients/${CLIENT.id}/projects?limit=50`);
  });

  it("propagates 409 as ApiError with status and detail", async () => {
    nextResponse = { status: 409, body: { detail: "Client has 2 project(s); delete or archive them first" } };
    await assert.rejects(deleteClient(CLIENT.id), (e: unknown) =>
      e instanceof ApiError && e.status === 409 && e.detail === "Client has 2 project(s); delete or archive them first");
  });

  it("propagates 422 with field errors", async () => {
    nextResponse = { status: 422, body: { detail: [{ loc: ["body", "contact_email"], msg: "value is not a valid email address", type: "value_error" }] } };
    await assert.rejects(createClient({ name: "x", contact_email: "bad" }), (e: unknown) =>
      e instanceof ApiError && e.isValidation && e.fieldErrors.contact_email === "value is not a valid email address");
  });

  it("propagates 403 for a non-admin", async () => {
    nextResponse = { status: 403, body: { detail: "Insufficient permissions" } };
    await assert.rejects(createClient({ name: "x" }), (e: unknown) => e instanceof ApiError && e.status === 403);
  });

  it("turns a network failure into ApiError with status null", async () => {
    globalThis.fetch = async () => { throw new TypeError("Failed to fetch"); };
    await assert.rejects(listClients(), (e: unknown) => e instanceof ApiError && e.status === null && e.message === "Unable to reach the backend API");
  });

  it("clears the token and reports 401 as an expired session", async () => {
    nextResponse = { status: 401, body: { detail: "Not authenticated" } };
    await assert.rejects(listClients(), (e: unknown) => e instanceof ApiError && e.status === 401);
    assert.equal(tokenStore.get(), null);
  });
});
