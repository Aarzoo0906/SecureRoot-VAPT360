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
const { createProject, deleteProject, getProject, listClientProjects, updateProject, PROJECT_STATUSES } = await import("./projects.ts");

const CLIENT_ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
const PROJECT = { id: "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d", client_id: CLIENT_ID, name: "Q4 web assessment", description: null,
  status: "planning", code: null, project_type: null, priority: "medium", start_date: null, end_date: null, created_by_id: null, created_at: "2026-11-11T10:00:00Z", updated_at: "2026-11-11T10:00:00Z" };

beforeEach(() => { calls.length = 0; globalThis.fetch = fakeFetch; tokenStore.set("test-token"); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("projects service", () => {
  it("exposes the backend status values in order", () => {
    assert.deepEqual([...PROJECT_STATUSES], ["planning", "active", "on_hold", "completed", "archived"]);
  });

  it("lists a client's projects (nested path, Bearer header)", async () => {
    nextResponse = { status: 200, body: [PROJECT] };
    const rows = await listClientProjects(CLIENT_ID, { limit: 200 });
    assert.deepEqual(rows, [PROJECT]);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/clients/${CLIENT_ID}/projects?limit=200`);
    assert.equal(calls[0].headers.Authorization, "Bearer test-token");
  });

  it("gets a project by id", async () => {
    nextResponse = { status: 200, body: PROJECT };
    assert.equal((await getProject(PROJECT.id)).name, "Q4 web assessment");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/projects/${PROJECT.id}`);
  });

  it("creates under the client URL; client_id never in the body", async () => {
    nextResponse = { status: 201, body: PROJECT };
    await createProject(CLIENT_ID, { name: "Q4 web assessment", status: "planning", start_date: "2026-11-01" });
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/clients/${CLIENT_ID}/projects`);
    assert.deepEqual(calls[0].body, { name: "Q4 web assessment", status: "planning", start_date: "2026-11-01" });
    assert.ok(!("client_id" in (calls[0].body as object)));
  });

  it("updates with PATCH and only the given fields", async () => {
    nextResponse = { status: 200, body: { ...PROJECT, status: "active" } };
    await updateProject(PROJECT.id, { status: "active", end_date: null });
    assert.equal(calls[0].method, "PATCH");
    assert.equal(calls[0].url, `http://127.0.0.1:8000/api/v1/projects/${PROJECT.id}`);
    assert.deepEqual(calls[0].body, { status: "active", end_date: null });
  });

  it("deletes with DELETE and resolves on 204", async () => {
    nextResponse = { status: 204 };
    assert.equal(await deleteProject(PROJECT.id), undefined);
    assert.equal(calls[0].method, "DELETE");
  });

  it("propagates 409 (conflict), 404, 403, 401 and 422", async () => {
    nextResponse = { status: 409, body: { detail: "Project has 2 asset(s), 0 scan job(s) and 1 authorization record(s); archive it instead of deleting" } };
    await assert.rejects(deleteProject(PROJECT.id), (e: unknown) => e instanceof ApiError && e.status === 409 && /archive it/.test(e.detail ?? ""));
    nextResponse = { status: 404, body: { detail: "Project not found" } };
    await assert.rejects(getProject(PROJECT.id), (e: unknown) => e instanceof ApiError && e.status === 404);
    nextResponse = { status: 403, body: { detail: "Insufficient permissions" } };
    await assert.rejects(createProject(CLIENT_ID, { name: "x" }), (e: unknown) => e instanceof ApiError && e.status === 403);
    nextResponse = { status: 422, body: { detail: [{ loc: ["body", "end_date"], msg: "Value error, end_date must be on or after start_date", type: "value_error" }] } };
    await assert.rejects(createProject(CLIENT_ID, { name: "x", start_date: "2026-12-01", end_date: "2026-11-01" }),
      (e: unknown) => e instanceof ApiError && e.isValidation && e.fieldErrors.end_date === "end_date must be on or after start_date");
    nextResponse = { status: 401, body: { detail: "Not authenticated" } };
    await assert.rejects(getProject(PROJECT.id), (e: unknown) => e instanceof ApiError && e.status === 401);
    assert.equal(tokenStore.get(), null);
  });
});
