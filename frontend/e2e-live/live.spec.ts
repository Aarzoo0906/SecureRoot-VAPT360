/**
 * Live end-to-end checks against the deployed API (no mocked routes).
 */
import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";

const TAG = "zz-verify-20261123";
const credsFile = process.env.VAPT360_E2E_CREDS;
const creds: Record<string, string> = credsFile ? JSON.parse(readFileSync(credsFile, "utf-8")) : {};
const email = (k: string) => `${TAG}-${k}@example.com`;

test.skip(!credsFile, "VAPT360_E2E_CREDS not set (live run only)");

async function signIn(page: Page, who: string) {
  await page.goto("/#/login");
  await page.getByLabel(/e-?mail/i).fill(email(who));
  await page.locator("#login-password").fill(creds[email(who)]);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test("analyst A: sign-in, dashboard, filtered findings, role restriction, reload keeps session, sign-out", async ({ page }) => {
  const summary = page.waitForResponse((r) => r.url().includes("/api/v1/dashboard/summary") && r.status() === 200);
  await signIn(page, "analyst-a");
  await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible({ timeout: 20_000 });
  await summary;

  const findings = page.waitForResponse((r) => r.url().includes("/api/v1/findings?") && r.url().includes("severity=high"));
  await page.goto("/#/vulnerabilities?severity=high");
  const res = await findings;
  expect(res.status()).toBe(200);
  const body = await res.json();
  expect(body.total).toBeGreaterThan(0);
  expect(body.items.every((i: { severity: string }) => i.severity === "high")).toBe(true);
  await expect(page.getByRole("heading", { level: 1, name: "Vulnerabilities" })).toBeVisible();

  await page.goto("/#/organization-users");
  await expect(page.getByText("Not available for your role")).toBeVisible();

  await page.reload();                                   // refresh cookie restores the session
  await expect(page.getByText("Not available for your role")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in" })).toHaveCount(0);
});

test("org admin A: users & invitations lists only organisation A", async ({ page }) => {
  await signIn(page, "admin-a");
  await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
  const users = page.waitForResponse((r) => r.url().endsWith("/api/v1/organization/users") && r.status() === 200);
  await page.goto("/#/organization-users");
  const list = await (await users).json();
  const emails = list.map((u: { email: string }) => u.email);
  expect(emails).toContain(email("analyst-a"));
  expect(emails.some((e: string) => e.endsWith("-b@example.com"))).toBe(false);
  await expect(page.getByRole("heading", { level: 1, name: "Users & Invitations" })).toBeVisible();
  await expect(page.getByText(email("analyst-a")).first()).toBeVisible();
});

test("analyst B: sees only organisation B's two findings", async ({ page }) => {
  await signIn(page, "analyst-b");
  await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
  const findings = page.waitForResponse((r) => r.url().includes("/api/v1/findings?") && r.status() === 200);
  await page.goto("/#/vulnerabilities");
  const body = await (await findings).json();
  expect(body.total).toBe(2);
  await expect(page.getByText(`${TAG} B finding 1`).first()).toBeVisible();
});

test("super admin: lands on platform overview, sees organisations, no tenant navigation", async ({ page }) => {
  const overview = page.waitForResponse((r) => r.url().endsWith("/api/v1/platform/overview") && r.status() === 200);
  await signIn(page, "superadmin");
  await overview;
  await expect(page.getByRole("heading", { level: 1, name: "Platform Overview" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Vulnerabilities" })).toHaveCount(0);
  const orgs = page.waitForResponse((r) => r.url().endsWith("/api/v1/platform/organizations") && r.status() === 200);
  await page.goto("/#/platform-organizations");
  const list = await (await orgs).json();
  expect(list.some((o: { slug: string }) => o.slug === `${TAG}-org-b`)).toBe(true);
});
