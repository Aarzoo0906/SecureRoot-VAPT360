/**
 * A mocked VAPT360 API for smoke tests. Every request to the API origin is
 * answered here; anything unexpected gets a 404 and is recorded so a test can
 * assert that no unplanned endpoint was called.
 */
import { expect, type Page, type Route } from "@playwright/test";

export const API = "http://127.0.0.1:8000";
const APP_ORIGIN = "http://127.0.0.1:4173";

type Handler = (route: Route, body: unknown) => { status?: number; json?: unknown } | undefined;

export interface MockApi {
  calls: { method: string; path: string; body: unknown }[];
  unexpected: string[];
}

const CORS = {
  "access-control-allow-origin": APP_ORIGIN,
  "access-control-allow-credentials": "true",
  "access-control-allow-headers": "authorization, content-type, x-vapt360-request",
  "access-control-allow-methods": "GET, POST, PATCH, PUT, DELETE, OPTIONS",
  "access-control-expose-headers": "content-disposition, x-report-id",
};

export async function mockApi(page: Page, handlers: Record<string, Handler>): Promise<MockApi> {
  const state: MockApi = { calls: [], unexpected: [] };
  await page.route(`${API}/**`, async (route) => {
    const req = route.request();
    if (req.method() === "OPTIONS") return route.fulfill({ status: 204, headers: CORS });
    const path = new URL(req.url()).pathname;
    let body: unknown;
    try { body = req.postDataJSON(); } catch { body = req.postData(); }
    state.calls.push({ method: req.method(), path, body });
    const handler = handlers[`${req.method()} ${path}`];
    const result = handler ? handler(route, body) : undefined;
    if (!handler) state.unexpected.push(`${req.method()} ${path}`);
    const status = result?.status ?? (handler ? 200 : 404);
    const json = result?.json ?? (handler ? {} : { detail: "Not mocked" });
    return route.fulfill({ status, headers: { ...CORS, "content-type": "application/json" }, body: JSON.stringify(json) });
  });
  return state;
}

/** A syntactically valid, unsigned JWT-shaped string (the client only decodes `exp`). */
export function fakeAccessToken(): string {
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const exp = Math.floor(Date.now() / 1000) + 15 * 60;
  return `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "u", exp, jti: "j" })}.sig`;
}

export const SUPER_ADMIN = {
  id: "00000000-0000-4000-8000-0000000000aa", email: "operator@example.test", full_name: "Platform Operator",
  role: "super_admin", is_active: true, organization_id: null, created_at: "2026-11-23T00:00:00Z",
};

export const health: Record<string, Handler> = {
  "GET /health": () => ({ json: { status: "ok" } }),
  // Optional-module discovery (2026-11-27): with no module enabled the backend
  // does not mount GET /api/v1/modules, so the real answer is 404.
  "GET /api/v1/modules": () => ({ status: 404, json: { detail: "Not Found" } }),
};

/**
 * Sidebar redesign (2026-12-10): navigation groups are dropdowns and, by default, only the current page's group is
 * open. Open every closed group so tests can assert or click any item the role may see. Bounded: one click per group.
 */
export async function expandSidebarGroups(page: Page): Promise<void> {
  // Opens every collapsed sidebar group so that item labels are visible. Waits for the signed-in sidebar first; callers
  // whose groups depend on optional modules should first wait for one of those module items to be attached.
  const aside = page.locator('aside[aria-label="Primary navigation"]');
  await expect(aside.getByRole("navigation", { name: "Main" })).toBeVisible();
  const closed = aside.locator('button[data-nav-group][aria-expanded="false"]');
  await expect(async () => {
    if ((await closed.count()) > 0) await closed.first().click();
    await expect(closed).toHaveCount(0, { timeout: 250 });
  }).toPass({ timeout: 10_000 });
}
