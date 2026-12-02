/**
 * Shared helpers for the real integration tests. No request is intercepted or
 * answered here: every API call reaches the real backend.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, request as pwRequest, type APIRequestContext, type Browser, type BrowserContext, type Page } from "@playwright/test";

export const API = process.env.CP4B_API as string;
export const APP = process.env.CP4B_APP_URL as string;

export interface SeededUser { email: string; password: string; id: string; role: string }
export interface Seed {
  users: Record<"admin" | "analyst" | "viewer" | "outsider" | "admin_b", SeededUser>;
  org_a: string; org_b: string; project_a: string; project_b: string; project_c: string; asset_a: string;
  project_a_name: string; asset_a_name: string;
}
export const SEED: Seed = JSON.parse(readFileSync(process.env.CP4B_CREDENTIALS as string, "utf8"));

export const sha256 = (data: Buffer | string) => createHash("sha256").update(data).digest("hex");

export interface Traffic { requests: { method: string; url: string }[]; responses: { method: string; url: string; status: number }[] }

/** A fresh, isolated browser context signed in through the real login form. */
export async function signIn(browser: Browser, who: keyof Seed["users"], hash: string): Promise<{ context: BrowserContext; page: Page; traffic: Traffic }> {
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 }, acceptDownloads: true });
  const page = await context.newPage();
  await page.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, SEED.project_a);
  const traffic: Traffic = { requests: [], responses: [] };
  page.on("request", (r) => { if (!r.url().startsWith(APP)) traffic.requests.push({ method: r.method(), url: r.url() }); });
  page.on("response", (r) => { if (!r.url().startsWith(APP)) traffic.responses.push({ method: r.request().method(), url: r.url(), status: r.status() }); });
  await page.goto(`/${hash}`);
  const user = SEED.users[who];
  await page.getByLabel(/e-?mail/i).fill(user.email);
  await page.locator("#login-password").fill(user.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("navigation").first()).toBeVisible({ timeout: 30_000 });
  return { context, page, traffic };
}

/** Every request the browser sent left only for the isolated backend. */
export function expectOnlyBackend(traffic: Traffic) {
  const foreign = traffic.requests.filter((r) => !r.url.startsWith(`${API}/`));
  expect(foreign).toEqual([]);
}

/** An API client with a bearer token from the real login endpoint. */
export async function apiAs(who: keyof Seed["users"]): Promise<APIRequestContext> {
  const anon = await pwRequest.newContext({ baseURL: API });
  const res = await anon.post("/api/v1/auth/login", { data: { email: SEED.users[who].email, password: SEED.users[who].password } });
  expect(res.status(), `login ${who}`).toBe(200);
  const { access_token } = await res.json();
  await anon.dispose();
  return pwRequest.newContext({ baseURL: API, extraHTTPHeaders: { Authorization: `Bearer ${access_token}` } });
}

export const go = (p: Page, hash: string) => p.evaluate((h) => { window.location.hash = h; }, hash);
