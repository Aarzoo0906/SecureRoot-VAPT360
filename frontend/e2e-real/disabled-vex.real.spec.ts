/**
 * VEX module DISABLED against the REAL backend (Phase 2B): the isolated API on 127.0.0.1:8011 runs with
 * FEATURE_SBOM_ENABLED=true, FEATURE_SBOM_VULNERABILITIES_ENABLED=true and FEATURE_SBOM_VEX_ENABLED=false on the
 * same disposable database (which already holds VEX documents and a decision from vex.real.spec.ts). No route is
 * mocked.
 *
 * Expected: SBOM and SBOM Vulnerabilities work unchanged; VEX is invisible (no navigation entry, no cards), its
 * page says "not enabled", and every VEX API route is absent (404).
 */
import { expect as baseExpect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { API, apiAs, APP, expectOnlyBackend, go, type Traffic } from "./support";

const expect = baseExpect.configure({ timeout: 20_000 });
const SEED = JSON.parse(readFileSync(process.env.CP4B_CREDENTIALS as string, "utf8")) as {
  users: Record<string, { email: string; password: string }>; project_a: string; lodash_key: string;
};
const V = "/api/v1/sbom/vex";

test("VEX disabled: hidden navigation and cards, page not enabled, routes 404, Phase 2A unchanged", async ({ browser }) => {
  expect(API).toBe("http://127.0.0.1:8011");
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 } });
  const p = await context.newPage();
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, SEED.project_a);
  const traffic: Traffic = { requests: [], responses: [] };
  const consoleErrors: string[] = [];
  p.on("request", (r) => { if (!r.url().startsWith(APP)) traffic.requests.push({ method: r.method(), url: r.url() }); });
  p.on("response", (r) => { if (!r.url().startsWith(APP)) traffic.responses.push({ method: r.request().method(), url: r.url(), status: r.status() }); });
  p.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
  p.on("pageerror", (e) => consoleErrors.push(`pageerror: ${e.message}`));
  await p.goto("/#/sbom-vulnerabilities/CVE-2099-0001");
  await p.getByLabel(/e-?mail/i).fill(SEED.users.admin.email);
  await p.locator("#login-password").fill(SEED.users.admin.password);
  await p.getByRole("button", { name: "Sign in" }).click();
  const nav = p.getByRole("navigation").first();
  await expect(nav).toBeVisible({ timeout: 30_000 });

  await expect(nav.getByText("SBOM Vulnerabilities")).toBeVisible();
  await expect(nav.getByText("VEX", { exact: true })).toHaveCount(0);
  // Phase 2A detail works; no VEX card.
  await expect(p.getByText("p2b-lodash").first()).toBeVisible();
  await expect(p.getByTestId("vex-vulnerability-card")).toHaveCount(0);
  await go(p, `#/sbom-inventory/${SEED.lodash_key}/vulnerabilities`);
  await expect(p.getByRole("tab", { name: "Vulnerabilities" })).toHaveAttribute("aria-selected", "true");
  await expect(p.getByTestId("vex-component-card")).toHaveCount(0);
  await go(p, "#/sbom-vex?tab=review");
  await expect(p.getByText("This module is not enabled")).toBeVisible();

  const admin = await apiAs("admin");
  const modules = await (await admin.get("/api/v1/modules")).json();
  expect(modules.modules.map((m: { key: string }) => m.key).sort()).toEqual(["sbom", "sbom-vulnerabilities"]);
  for (const path of ["/overview", "/status", "/documents", "/statements", "/reconciliation", `/vulnerabilities/CVE-2099-0001`,
                      `/components/${SEED.lodash_key}`]) {
    expect((await admin.get(`${V}${path}?project_id=${SEED.project_a}`)).status(), path).toBe(404);
  }
  expect((await admin.post(`${V}/documents?project_id=${SEED.project_a}`, { data: "{}", headers: { "content-type": "application/json" } })).status()).toBe(404);
  expect((await admin.post(`${V}/decisions?project_id=${SEED.project_a}`, { data: {} })).status()).toBe(404);
  // Phase 2A still answers.
  expect((await admin.get(`/api/v1/sbom/vulnerabilities/CVE-2099-0001?project_id=${SEED.project_a}`)).status()).toBe(200);
  await admin.dispose();

  expect(traffic.requests.filter((r) => new URL(r.url).pathname.startsWith(V))).toEqual([]);
  expect(consoleErrors.filter((t) => !/^Failed to load resource: the server responded with a status of (401|404)/.test(t))).toEqual([]);
  expectOnlyBackend(traffic);
  await context.close();
});
