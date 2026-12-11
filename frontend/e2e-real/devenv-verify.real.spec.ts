/**
 * Standard development environment verification (2026-12-09): real browser against the Vite dev server on 5173 and
 * the API on 8000 (guarded demo database). Run with playwright.demo.config.ts, DEMO_SPEC=devenv, DEMO_STANDARD_DEV=1.
 *
 * Proves that every Phase 1-3 page reaches the backend (no "Unable to reach the backend API", no "module not
 * enabled", no failed request, no 5xx), covers what the demonstration walkthrough leaves out (SPDX parsing,
 * dependency relationships, Finding Management list and detail) and re-runs its steps 13-15 (rescan, scan history,
 * digests, exports, organisation isolation). All advisories are SYNTHETIC (CVE-2099-*).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, request as pwRequest, test, type APIRequestContext, type Page } from "@playwright/test";

const APP = process.env.DEMO_APP_URL as string;
const API = process.env.DEMO_API as string;
const SEED = JSON.parse(readFileSync(process.env.DEMO_SEED as string, "utf8"));
const SHOTS = join(process.env.DEMO_OUT as string, "screenshots");
const SPDX = join(process.cwd(), "..", "backend", "tests", "fixtures", "sbom", "spdx-2.3.json");   // run from frontend/
const P: string = SEED.project_a;
const DEBIAN: string = SEED.assets.debian;
const password = (who: string) => readFileSync(join(process.env.DEMO_SECRETS as string, SEED.users[who].password_file), "utf8").trim();
const RUN = new Date().toISOString().replace(/\.\d+Z$/, "Z");
const UNREACHABLE = "Unable to reach the backend API";

let shot = 0;
async function snap(p: Page, label: string) {
  shot += 1;
  await p.waitForTimeout(400);
  await p.screenshot({ path: join(SHOTS, `${String(shot).padStart(2, "0")}-${label}.png`), fullPage: false });
}

async function apiAs(who: string): Promise<APIRequestContext> {
  const anon = await pwRequest.newContext({ baseURL: API });
  const res = await anon.post("/api/v1/auth/login", { data: { email: SEED.users[who].email, password: password(who) } });
  expect(res.status(), `API login ${who}`).toBe(200);
  const { access_token } = await res.json();
  await anon.dispose();
  return pwRequest.newContext({ baseURL: API, extraHTTPHeaders: { Authorization: `Bearer ${access_token}` } });
}

async function signIn(p: Page, base: string, who: string) {
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* blocked */ } }, P);
  await p.goto(`${base}/#/login`);
  await p.getByLabel(/e-?mail/i).fill(SEED.users[who].email);
  await p.locator("#login-password").fill(password(who));
  await p.getByRole("button", { name: "Sign in" }).click();
  await expect(p.getByRole("navigation").first()).toBeVisible({ timeout: 30_000 });
}

const go = (p: Page, hash: string) => p.evaluate((h) => { window.location.hash = h; }, hash);

async function image(api: APIRequestContext) {
  const r = await api.get(`/api/v1/container/images/${DEBIAN}`, { params: { project_id: P } });
  expect(r.status()).toBe(200);
  return r.json();
}

/** A page is healthy when it rendered, is not the module placeholder and shows no backend-unreachable error. */
async function healthy(p: Page, hash: string, label: string, ready: RegExp | string) {
  await go(p, hash);
  await expect(p.getByRole("main")).toBeVisible();
  await expect(p.getByText(ready).first()).toBeVisible({ timeout: 30_000 });
  await expect(p.getByText("This module is not enabled")).toHaveCount(0);
  await expect(p.getByText(UNREACHABLE)).toHaveCount(0);
  await snap(p, label);
}

test("standard development environment: 127.0.0.1:5173 -> 127.0.0.1:8000 (demo database)", async ({ page: p, browser }) => {
  const errors: string[] = [];
  const failedRequests: string[] = [];
  const apiCalls: { status: number; url: string }[] = [];
  const watch = (page: Page) => {
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    page.on("pageerror", (e) => errors.push(String(e)));
    // net::ERR_ABORTED is the app cancelling its own request (AbortController on navigation/unmount; the dev server's
    // StrictMode mounts twice). Connection refusals and CORS rejections - what "Unable to reach the backend API"
    // means - surface as other error texts and fail the test.
    page.on("requestfailed", (r) => {
      const why = r.failure()?.errorText ?? "unknown";
      if (why !== "net::ERR_ABORTED") failedRequests.push(`${why} ${r.url()}`);
    });
    page.on("response", (r) => { if (r.url().startsWith(`${API}/`)) apiCalls.push({ status: r.status(), url: r.url() }); });
  };
  watch(p);
  const api = await apiAs("analyst");

  await test.step("1 sign in on the dev server; module discovery reaches the API", async () => {
    const modules = p.waitForResponse((r) => r.url() === `${API}/api/v1/modules`);
    await signIn(p, APP, "analyst");
    const res = await modules;
    expect(res.status()).toBe(200);
    const keys = ((await res.json()).modules as { key: string }[]).map((m) => m.key).sort();
    expect(keys).toEqual(expect.arrayContaining(["container-scanning", "sbom", "sbom-vex", "sbom-vulnerabilities"]));
    for (const label of ["SBOM Overview", "SBOM Vulnerabilities", "VEX", "Container Images", "Registries"]) {
      await expect(p.getByRole("navigation").getByText(label, { exact: true })).toBeVisible();
    }
    await snap(p, "signed-in-modules");
  });

  await test.step("2 every Phase 1-3 page reaches the backend", async () => {
    await healthy(p, "#/dashboard", "dashboard", "Security Overview");
    await healthy(p, "#/vulnerabilities", "vulnerability-management", /CVE-2099-/);
    await healthy(p, "#/scan-history", "scan-history-page", "Scan History");
    await healthy(p, "#/sbom-overview", "sbom-overview", "SBOM Overview");
    await healthy(p, "#/sbom-documents", "sbom-documents", "payments-portal");
    await healthy(p, "#/sbom-inventory", "component-inventory", "Component Inventory");
    await healthy(p, "#/sbom-components", "sbom-components", "SBOM Components");
    await healthy(p, "#/sbom-dependencies", "sbom-dependencies", "SBOM Dependencies");
    await healthy(p, "#/sbom-vulnerabilities", "sbom-vulnerabilities", /CVE-2099-3001/);
    await healthy(p, "#/sbom-vex", "vex", "VEX");
    await healthy(p, "#/container-registries", "registries", "docker.io");
    await healthy(p, "#/container-images", "container-images", "docker.io/library/debian:12-slim");
  });

  await test.step("3 Phase 1: SPDX 2.3 JSON upload is parsed; components and dependency relationships", async () => {
    const doc = JSON.parse(readFileSync(SPDX, "utf8"));
    doc.documentNamespace = `${doc.documentNamespace}-devenv-${Date.now().toString(16)}`;   // a genuine first import
    doc.creationInfo.created = RUN;
    await go(p, "#/sbom-documents");
    await p.getByRole("button", { name: "Upload SBOM" }).first().click();
    const dialog = p.getByRole("dialog", { name: "Upload SBOM" });
    await p.getByTestId("sbom-file-input").setInputFiles({ name: "acme-portal.spdx.json", mimeType: "application/json",
                                                           buffer: Buffer.from(JSON.stringify(doc, null, 1)) });
    await p.getByRole("button", { name: "Upload and import" }).click();
    await expect(dialog.getByText(/Imported acme-portal/i).first()).toBeVisible({ timeout: 60_000 });
    await expect(dialog.getByText(/SPDX/).first()).toBeVisible();
    await snap(p, "spdx-imported");
    await dialog.getByRole("button", { name: "Open document" }).click();
    await expect(p.getByRole("heading", { name: "acme-portal-3.2.0" })).toBeVisible({ timeout: 30_000 });
    await p.getByRole("tab", { name: "Components", exact: true }).click();
    await expect(p.getByText("lodash").first()).toBeVisible();
    await snap(p, "spdx-components");
    await p.getByRole("tab", { name: "Dependencies", exact: true }).click();
    await expect(p.getByText("commons-text").first()).toBeVisible();
    await snap(p, "spdx-dependencies");
  });

  await test.step("4 Phase 2: Finding Management list and detail", async () => {
    await go(p, "#/vulnerabilities");
    const row = p.getByText(/CVE-2099-3001 in apt 2\.6\.2/).first();
    await expect(row).toBeVisible({ timeout: 30_000 });
    await row.click();
    await expect(p.getByRole("heading", { name: "CVE-2099-3001 in apt 2.6.2", level: 2 })).toBeVisible({ timeout: 30_000 });
    await expect(p.getByRole("heading", { name: "Remediation guidance" })).toBeVisible();
    await expect(p.getByText(UNREACHABLE)).toHaveCount(0);
    await snap(p, "finding-detail");
  });

  await test.step("5 Phase 3: rescan through the worker, scan history and digests", async () => {
    await go(p, `#/container-images/${DEBIAN}`);
    const before = await image(api);
    await p.getByRole("button", { name: "Scan image" }).click();
    await expect.poll(async () => (await image(api)).results.length, { timeout: 180_000, intervals: [2_000] }).toBe(before.results.length + 1);
    await p.getByRole("button", { name: "Refresh" }).click();
    await p.getByRole("tab", { name: "Scan history", exact: true }).click();
    await expect(p.getByRole("table", { name: "Image scan results" }).locator("tbody tr")).toHaveCount(before.results.length + 1);
    await snap(p, "image-scan-history");
    await p.getByRole("tab", { name: "Digests", exact: true }).click();
    await expect(p.getByRole("table", { name: "Image digests" }).getByText("Current")).toHaveCount(1);
    await snap(p, "image-digests");
  });

  await test.step("6 Phase 3: CSV, JSON and PDF exports", async () => {
    await p.getByRole("tab", { name: "Overview", exact: true }).click();
    for (const label of ["CSV", "JSON", "PDF report"]) {
      const [download] = await Promise.all([p.waitForEvent("download", { timeout: 120_000 }),
                                            p.getByRole("button", { name: label, exact: true }).click()]);
      const target = join(process.env.DEMO_OUT as string, "exports", download.suggestedFilename());
      await download.saveAs(target);
      expect(readFileSync(target).length).toBeGreaterThan(100);
    }
    await snap(p, "exports");
  });

  await test.step("7 organisation isolation: the other organisation gets 404", async () => {
    const b = await apiAs("admin_b");
    expect((await b.get(`/api/v1/container/images/${DEBIAN}`, { params: { project_id: P } })).status()).toBe(404);
    expect((await b.get("/api/v1/sbom/vulnerabilities", { params: { project_id: P } })).status()).toBe(404);
    await b.dispose();
  });

  await test.step("8 http://localhost:5173 also reaches the API (CORS); a reload there signs out (SameSite=Strict)", async () => {
    const ctx = await browser.newContext();
    const q = await ctx.newPage();
    watch(q);
    const local = APP.replace("127.0.0.1", "localhost");
    await signIn(q, local, "analyst");
    await go(q, "#/vulnerabilities");
    await expect(q.getByText(/CVE-2099-/).first()).toBeVisible({ timeout: 30_000 });
    await expect(q.getByText(UNREACHABLE)).toHaveCount(0);
    await snap(q, "localhost-vulnerabilities");
    await q.reload();
    await expect(q.getByRole("button", { name: "Sign in" }).first()).toBeVisible({ timeout: 30_000 });
    await snap(q, "localhost-reload-signed-out");
    await ctx.close();
  });

  await api.dispose();
  const server = apiCalls.filter((c) => c.status >= 500);
  const unexpected = apiCalls.filter((c) => c.status >= 400 && c.status < 500 && !/\/api\/v1\/auth\/refresh$/.test(c.url));
  console.log(`API calls from the browser: ${apiCalls.length} (2xx/3xx ${apiCalls.filter((c) => c.status < 400).length}, ` +
              `401 on /auth/refresh ${apiCalls.length - apiCalls.filter((c) => c.status < 400).length - server.length - unexpected.length})`);
  expect(server, "API 5xx responses").toEqual([]);
  expect(unexpected, "unexpected API 4xx responses").toEqual([]);
  expect(failedRequests, "network-level request failures").toEqual([]);
  expect(errors.filter((e) => !/^Failed to load resource: the server responded with a status of 401\b/.test(e)),
         "browser console errors").toEqual([]);
});
