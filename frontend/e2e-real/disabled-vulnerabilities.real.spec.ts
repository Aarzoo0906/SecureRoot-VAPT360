/**
 * Vulnerability module DISABLED against the REAL backend (Phase 2A): the isolated API on 127.0.0.1:8011 runs
 * with FEATURE_SBOM_ENABLED=true and FEATURE_SBOM_VULNERABILITIES_ENABLED=false on the same disposable database
 * (which holds the completed analysis of project_vuln). No route is mocked.
 *
 * Expected: the SBOM module (Phase 1) works unchanged; the vulnerability module is invisible (no navigation
 * entry, no component tab), its pages say "not enabled", and its API routes do not exist (404).
 */
import { expect as baseExpect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { API, apiAs, APP, expectOnlyBackend, go, type Traffic } from "./support";

const expect = baseExpect.configure({ timeout: 20_000 });
const SEED = JSON.parse(readFileSync(process.env.CP4B_CREDENTIALS as string, "utf8")) as {
  users: Record<string, { email: string; password: string }>; project_vuln: string; vuln_component_key: string;
};
const V = "/api/v1/sbom";

test("vulnerabilities disabled: hidden navigation and tab, pages not enabled, routes 404, SBOM unchanged", async ({ browser }) => {
  expect(API).toBe("http://127.0.0.1:8011");
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 } });
  const p = await context.newPage();
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, SEED.project_vuln);
  const traffic: Traffic = { requests: [], responses: [] };
  const consoleErrors: string[] = [];
  p.on("request", (r) => { if (!r.url().startsWith(APP)) traffic.requests.push({ method: r.method(), url: r.url() }); });
  p.on("response", (r) => { if (!r.url().startsWith(APP)) traffic.responses.push({ method: r.request().method(), url: r.url(), status: r.status() }); });
  p.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
  p.on("pageerror", (e) => consoleErrors.push(`pageerror: ${e.message}`));
  await p.goto("/#/sbom-documents");
  await p.getByLabel(/e-?mail/i).fill(SEED.users.admin.email);
  await p.locator("#login-password").fill(SEED.users.admin.password);
  await p.getByRole("button", { name: "Sign in" }).click();
  const nav = p.getByRole("navigation").first();
  await expect(nav).toBeVisible({ timeout: 30_000 });

  // Phase 1 SBOM: navigation present, the project's documents listed.
  for (const label of ["SBOM Overview", "SBOM Documents", "Component Inventory", "SBOM Components", "SBOM Dependencies"]) await expect(nav.getByText(label)).toBeVisible();
  await expect(nav.getByText("SBOM Vulnerabilities")).toHaveCount(0);
  await expect(p.getByText("p2a-vuln.cdx.json").first()).toBeVisible();
  // The vulnerability pages say "not enabled".
  for (const hash of ["#/sbom-vulnerabilities", "#/sbom-vulnerabilities/CVE-2099-0001"]) {
    await go(p, hash);
    await expect(p.getByText("This module is not enabled")).toBeVisible();
    await expect(p.getByRole("heading", { name: "SBOM Vulnerabilities", level: 2 })).toHaveCount(0);
  }
  // The component detail has no Vulnerabilities tab (even when linked directly); its SBOM tabs work.
  await go(p, `#/sbom-inventory/${SEED.vuln_component_key}/vulnerabilities`);
  await expect(p.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  await expect(p.getByRole("tab", { name: "Vulnerabilities" })).toHaveCount(0);
  await expect(p.getByRole("heading", { name: "p2a-lodash" })).toBeVisible();

  // API: discovery lists only "sbom"; every vulnerability route is absent; SBOM routes work.
  const admin = await apiAs("admin");
  const modules = await (await admin.get("/api/v1/modules")).json();
  expect(modules.modules.map((m: { key: string }) => m.key)).toEqual(["sbom"]);
  for (const path of [`${V}/vulnerabilities?project_id=${SEED.project_vuln}`, `${V}/vulnerabilities/CVE-2099-0001?project_id=${SEED.project_vuln}`,
                      `${V}/vulnerabilities/CVE-2099-0001/findings?project_id=${SEED.project_vuln}`,
                      `${V}/components/${SEED.vuln_component_key}/vulnerabilities?project_id=${SEED.project_vuln}`,
                      `${V}/vulnerability-analyses/latest?project_id=${SEED.project_vuln}`, `${V}/vulnerability-intelligence/status`]) {
    expect((await admin.get(path)).status(), path).toBe(404);
  }
  expect((await admin.post(`${V}/vulnerability-analyses?project_id=${SEED.project_vuln}`)).status()).toBe(404);
  const docs = await admin.get(`${V}/documents?project_id=${SEED.project_vuln}`);
  expect(docs.status()).toBe(200);
  expect((await docs.json()).total).toBe(2);
  expect((await admin.get(`${V}/components/${SEED.vuln_component_key}?project_id=${SEED.project_vuln}`)).status()).toBe(200);
  await admin.dispose();

  // The browser never called a vulnerability endpoint and talked only to the isolated backend.
  expect(traffic.requests.filter((r) => /vulnerab/.test(new URL(r.url).pathname) && new URL(r.url).pathname.startsWith(V))).toEqual([]);
  expect(traffic.responses.filter((r) => new URL(r.url).pathname === "/api/v1/modules").every((r) => r.status === 200)).toBe(true);
  expect(consoleErrors.filter((t) => !/^Failed to load resource: the server responded with a status of (401|404)/.test(t))).toEqual([]);
  expectOnlyBackend(traffic);
  await context.close();
});
