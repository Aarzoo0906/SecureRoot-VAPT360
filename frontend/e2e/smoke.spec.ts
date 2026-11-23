/**
 * Phase 1 smoke tests against a mocked API (see e2e/fixtures.ts).
 */
import { expect, test } from "@playwright/test";
import { API, SUPER_ADMIN, fakeAccessToken, health, mockApi } from "./fixtures";

const signedOut = {
  ...health,
  "POST /api/v1/auth/refresh": () => ({ status: 401, json: { detail: "No session" } }),
  "GET /api/v1/auth/registration": () => ({ json: { enabled: false } }),
};

test("signed-out visitor reaches the sign-in page and no token is stored in web storage", async ({ page }) => {
  const api = await mockApi(page, signedOut);
  await page.goto("/#/login");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  const stored = await page.evaluate(() => JSON.stringify({ ...sessionStorage }) + JSON.stringify({ ...localStorage }));
  expect(stored).not.toMatch(/token/i);
  const refresh = api.calls.find((c) => c.path === "/api/v1/auth/refresh");
  expect(refresh, "the app tries to restore the session from the refresh cookie").toBeTruthy();
});

test("forgot password shows the same generic answer and the development link", async ({ page }) => {
  const api = await mockApi(page, {
    ...signedOut,
    "POST /api/v1/auth/password-reset/request": () => ({
      status: 202,
      json: { detail: "If the account exists, a reset link has been sent.", dev_reset_url: "http://127.0.0.1:4173/#/reset-password?token=dev-token-aaaaaaaaaaaaaaaaaaaaaaaa" },
    }),
  });
  await page.goto("/#/forgot-password");
  await page.getByLabel(/e-?mail/i).fill("someone@example.test");
  await page.getByRole("button", { name: /send|reset|request/i }).click();
  await expect(page.getByText("If the account exists, a reset link has been sent.")).toBeVisible();
  await expect(page.getByText(/development only/i)).toBeVisible();
  expect(api.calls.find((c) => c.path === "/api/v1/auth/password-reset/request")?.body).toEqual({ email: "someone@example.test" });
});

test("invitation token is removed from the address bar and sent only in a request body", async ({ page }) => {
  const token = "inv-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  const api = await mockApi(page, {
    ...signedOut,
    "POST /api/v1/auth/invitations/preview": () => ({
      json: { organization_name: "Example Org", email: "new@example.test", role: "analyst", expires_at: "2026-11-30T00:00:00Z" },
    }),
  });
  await page.goto(`/#/accept-invitation?token=${token}`);
  await expect(page.getByText("Example Org")).toBeVisible();
  expect(page.url()).not.toContain(token);
  const preview = api.calls.find((c) => c.path === "/api/v1/auth/invitations/preview");
  expect(preview?.body).toEqual({ token });
  expect(api.calls.every((c) => !c.path.includes(token))).toBe(true);
});

test("super admin signs in, lands on the platform overview and sees no tenant widgets", async ({ page }) => {
  const api = await mockApi(page, {
    ...signedOut,
    "POST /api/v1/auth/login": () => ({ json: { access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 } }),
    "GET /api/v1/auth/me": () => ({ json: SUPER_ADMIN }),
    "GET /api/v1/platform/overview": () => ({
      json: { organizations: 3, active_organizations: 2, suspended_organizations: 1, users: 11, projects: 7,
              scan_jobs: 42, open_findings: 19, worker_status: "healthy", healthy_workers: 1 },
    }),
    "GET /api/v1/platform/organizations": () => ({ json: [] }),
    "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
  });
  await page.goto("/#/login");
  await page.getByLabel(/e-?mail/i).fill(SUPER_ADMIN.email);
  await page.locator("#login-password").fill("not-a-real-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Super Admin").first()).toBeVisible();
  await expect(page.getByText("42")).toBeVisible();
  // No tenant endpoint may be called for the platform operator.
  const tenantCalls = api.calls.filter((c) => /\/(findings|projects|notifications|search|dashboard)/.test(c.path));
  expect(tenantCalls, JSON.stringify(tenantCalls)).toEqual([]);
  await expect(page.getByRole("combobox", { name: /search/i })).toHaveCount(0);
});

test("unexpected API paths are not called on the sign-in page", async ({ page }) => {
  const api = await mockApi(page, signedOut);
  await page.goto("/#/login");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  expect(api.unexpected, `unmocked: ${api.unexpected.join(", ")} (API ${API})`).toEqual([]);
});
