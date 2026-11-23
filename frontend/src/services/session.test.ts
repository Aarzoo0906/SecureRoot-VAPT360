/**
 * Session renewal in api.ts (2026-11-23): refresh cookie, one retry after a
 * 401, single-flight refresh, logout. `fetch` is replaced by a scripted fake.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

type Recorded = { url: string; method: string; headers: Record<string, string>; credentials: RequestCredentials | undefined };
const calls: Recorded[] = [];
type Handler = (url: string, headers: Record<string, string>) => Response | Promise<Response>;
let handler: Handler = () => json(200, {});
const realFetch = globalThis.fetch;
const fakeFetch: typeof fetch = async (input, init) => {
  const headers = (init?.headers as Record<string, string>) ?? {};
  calls.push({ url: String(input), method: init?.method ?? "GET", headers, credentials: init?.credentials });
  return handler(String(input), headers);
};
function json(status: number, body: unknown): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const { ApiError, CSRF_HEADER, refreshAccessToken, refreshDelayMs, request, requestBinary, tokenStore } = await import("./api.ts");
const auth = await import("./auth.ts");
const BASE = "http://127.0.0.1:8000";
const REFRESH = `${BASE}/api/v1/auth/refresh`;

let unauthorized = 0;
const off = tokenStore.onUnauthorized(() => { unauthorized += 1; });
void off;

beforeEach(() => { calls.length = 0; unauthorized = 0; globalThis.fetch = fakeFetch; tokenStore.set("old-token", 900); });
afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

describe("refresh after a 401", () => {
  it("renews once and repeats the request with the new token", async () => {
    handler = (url, headers) => {
      if (url === REFRESH) return json(200, { access_token: "new-token", token_type: "bearer", expires_in: 900 });
      return headers.Authorization === "Bearer new-token" ? json(200, { ok: true }) : json(401, { detail: "expired" });
    };
    const data = await request<{ ok: boolean }>("/api/v1/clients");
    assert.deepEqual(data, { ok: true });
    assert.deepEqual(calls.map((c) => c.url), [`${BASE}/api/v1/clients`, REFRESH, `${BASE}/api/v1/clients`]);
    assert.equal(calls[0].headers.Authorization, "Bearer old-token");
    assert.equal(calls[2].headers.Authorization, "Bearer new-token");
    assert.equal(tokenStore.get(), "new-token");
    assert.equal(unauthorized, 0);
  });

  it("calls /auth/refresh with the CSRF header, the cookie and no bearer", async () => {
    handler = () => json(200, { access_token: "t2", token_type: "bearer", expires_in: 600 });
    const before = Date.now();
    assert.equal(await refreshAccessToken(), "t2");
    const c = calls[0];
    assert.equal(c.url, REFRESH);
    assert.equal(c.method, "POST");
    assert.equal(c.headers[CSRF_HEADER], "1");
    assert.equal(c.headers.Authorization, undefined);
    assert.equal(c.credentials, "include");
    const exp = tokenStore.expiresAt() ?? 0;
    assert.ok(exp >= before + 600_000 && exp <= Date.now() + 600_000);
  });

  it("ends the session when the refresh is refused (no repeat)", async () => {
    handler = () => json(401, { detail: "Session expired" });
    await assert.rejects(request("/api/v1/clients"), (e: unknown) => e instanceof ApiError && e.status === 401);
    assert.deepEqual(calls.map((c) => c.url), [`${BASE}/api/v1/clients`, REFRESH]);
    assert.equal(tokenStore.get(), null);
    assert.equal(unauthorized, 1);
  });

  it("ends the session when the repeated request is still 401", async () => {
    handler = (url) => (url === REFRESH ? json(200, { access_token: "t3", token_type: "bearer", expires_in: 900 }) : json(401, { detail: "nope" }));
    await assert.rejects(request("/api/v1/projects"), (e: unknown) => e instanceof ApiError && e.status === 401);
    assert.equal(calls.length, 3); // original, refresh, one repeat — never a loop
    assert.equal(tokenStore.get(), null);
    assert.equal(unauthorized, 1);
  });

  it("treats a network failure during refresh as a failed renewal", async () => {
    handler = (url) => { if (url === REFRESH) throw new TypeError("Failed to fetch"); return json(401, {}); };
    await assert.rejects(request("/api/v1/clients"), (e: unknown) => e instanceof ApiError && e.status === 401);
    assert.equal(tokenStore.get(), null);
  });

  it("shares one refresh between concurrent 401s (the server rotates the cookie)", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    handler = async (url, headers) => {
      if (url === REFRESH) { await gate; return json(200, { access_token: "shared", token_type: "bearer", expires_in: 900 }); }
      return headers.Authorization === "Bearer shared" ? json(200, { url }) : json(401, {});
    };
    const both = Promise.all([request("/api/v1/a"), request("/api/v1/b"), refreshAccessToken()]);
    await new Promise((r) => setTimeout(r, 10));
    release();
    await both;
    assert.equal(calls.filter((c) => c.url === REFRESH).length, 1);
  });

  it("does not refresh for public (auth: false) calls", async () => {
    handler = () => json(401, { detail: "Incorrect email or password" });
    await assert.rejects(request("/api/v1/auth/login", { method: "POST", body: {}, auth: false }),
      (e: unknown) => e instanceof ApiError && e.status === 401 && e.message === "Incorrect email or password");
    assert.equal(calls.length, 1);
    assert.equal(tokenStore.get(), "old-token");
    assert.equal(unauthorized, 0);
  });

  it("applies to binary downloads too", async () => {
    handler = (url, headers) => {
      if (url === REFRESH) return json(200, { access_token: "bin", token_type: "bearer", expires_in: 900 });
      return headers.Authorization === "Bearer bin"
        ? new Response(new Uint8Array([0x25, 0x50]), { status: 200, headers: { "Content-Type": "application/pdf" } })
        : json(401, {});
    };
    const res = await requestBinary("/api/v1/reports/r1/download", { method: "GET" });
    assert.equal(res.contentType, "application/pdf");
    assert.equal(calls.length, 3);
  });

  it("sends cookies only to /auth/* paths", async () => {
    handler = () => json(200, {});
    await request("/api/v1/clients");
    await request("/api/v1/auth/me");
    assert.equal(calls[0].credentials, "same-origin");
    assert.equal(calls[1].credentials, "include");
  });
});

describe("renewal timing", () => {
  it("renews a minute before a 15-minute token expires", () => {
    assert.equal(refreshDelayMs(900), 840_000);
  });
  it("uses a quarter of the lifetime for short tokens and never less than 5 s", () => {
    assert.equal(refreshDelayMs(60), 45_000);
    assert.equal(refreshDelayMs(4), 5_000);
    assert.equal(refreshDelayMs(-10), 5_000);
  });
});

describe("login, restore and logout", () => {
  it("login carries credentials (the cookie is set) and keeps the expiry", async () => {
    tokenStore.clear();
    handler = (url) => url.endsWith("/auth/login")
      ? json(200, { access_token: "fresh", token_type: "bearer", expires_in: 900 })
      : json(200, { id: "u1", email: "a@x", full_name: "A", role: "admin", is_active: true, organization_id: "o1", created_at: "2026-11-23T00:00:00Z" });
    const me = await auth.login("a@x", "pw");
    assert.equal(me.role, "admin");
    assert.equal(calls[0].credentials, "include");
    assert.equal(calls[0].headers.Authorization, undefined);
    assert.equal(calls[1].headers.Authorization, "Bearer fresh");
    assert.ok((tokenStore.expiresAt() ?? 0) > Date.now());
  });

  it("restoreSession returns null without a live cookie and the user with one", async () => {
    tokenStore.clear();
    handler = () => json(401, { detail: "Session expired" });
    assert.equal(await auth.restoreSession(), null);
    handler = (url) => url === REFRESH
      ? json(200, { access_token: "r", token_type: "bearer", expires_in: 900 })
      : json(200, { id: "u1", email: "a@x", full_name: "A", role: "super_admin", is_active: true, organization_id: null, created_at: "x" });
    const me = await auth.restoreSession();
    assert.equal(me?.role, "super_admin");
  });

  it("logout revokes on the server with bearer + cookie, then forgets the token", async () => {
    handler = () => json(204, null);
    await auth.logout();
    assert.equal(calls[0].url, `${BASE}/api/v1/auth/logout`);
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].headers.Authorization, "Bearer old-token");
    assert.equal(calls[0].credentials, "include");
    assert.equal(tokenStore.get(), null);
  });

  it("logout still clears local state when the server is unreachable", async () => {
    handler = () => { throw new TypeError("Failed to fetch"); };
    await auth.logout();
    assert.equal(tokenStore.get(), null);
  });
});
