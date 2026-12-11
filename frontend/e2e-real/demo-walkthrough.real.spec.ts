/**
 * Phase 1-3 integrated DEMONSTRATION walkthrough: real browser, real isolated API and database, no interception.
 * One recorded test, numbered steps, a screenshot per step. Run with playwright.demo.config.ts only.
 *
 * Container image -> scan (isolated worker) -> SBOM -> components -> normalisation and matching -> CVEs -> VEX ->
 * risk -> findings -> audit/history -> vulnerability management -> dashboard -> scan history -> export, and the reverse
 * path: a manually uploaded application SBOM -> analysis -> findings. All advisories are SYNTHETIC (CVE-2099-*).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, request as pwRequest, test, type APIRequestContext, type Page } from "@playwright/test";

const API = process.env.DEMO_API as string;
const SEED = JSON.parse(readFileSync(process.env.DEMO_SEED as string, "utf8"));
const INPUTS = process.env.DEMO_INPUTS as string;
const SHOTS = join(process.env.DEMO_OUT as string, "screenshots");
const P: string = SEED.project_a;
const DEBIAN: string = SEED.assets.debian;
const password = (who: string) => readFileSync(join(process.env.DEMO_SECRETS as string, SEED.users[who].password_file), "utf8").trim();
const file = (name: string) => ({ name, mimeType: name.endsWith(".xml") ? "application/xml" : "application/json",
                                  buffer: readFileSync(join(INPUTS, name)) });
// Re-runs share the demo database: stamp each run's JSON uploads (timestamp, serial, VEX @id) so every upload in a run
// is a genuine first import instead of a duplicate. The VEX v1/v2 pair keeps one @id per run (supersession).
const RUN = new Date().toISOString().replace(/\.\d+Z$/, "Z");
const RUN_HEX = Date.now().toString(16).padStart(12, "0").slice(-12);
function fresh(name: string) {
  const doc = JSON.parse(readFileSync(join(INPUTS, name), "utf8"));
  if (doc["@context"]) {
    doc["@id"] = `${doc["@id"]}/${RUN_HEX}`;
    doc.timestamp = RUN;
    if (doc.last_updated) doc.last_updated = RUN;
  } else {
    doc.serialNumber = `urn:uuid:${doc.serialNumber.slice(9, 33)}${RUN_HEX}`;
    doc.metadata.timestamp = RUN;
  }
  return { name, mimeType: "application/json", buffer: Buffer.from(JSON.stringify(doc, null, 1)) };
}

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

async function signIn(p: Page, who: string) {
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* blocked */ } }, P);
  await p.goto("/#/login");
  await p.getByLabel(/e-?mail/i).fill(SEED.users[who].email);
  await p.locator("#login-password").fill(password(who));
  await snap(p, `sign-in-${who}`);
  await p.getByRole("button", { name: "Sign in" }).click();
  await expect(p.getByRole("navigation").first()).toBeVisible({ timeout: 30_000 });
}

const go = (p: Page, hash: string) => p.evaluate((h) => { window.location.hash = h; }, hash);

async function image(api: APIRequestContext) {
  const r = await api.get(`/api/v1/container/images/${DEBIAN}`, { params: { project_id: P } });
  expect(r.status()).toBe(200);
  return r.json();
}

async function analysisIdle(api: APIRequestContext) {
  await expect.poll(async () => {
    const r = await api.get("/api/v1/sbom/vulnerability-analyses/latest", { params: { project_id: P } });
    const a = (await r.json()).analysis;
    return a ? a.status : "none";
  }, { timeout: 300_000, intervals: [2_000], message: "vulnerability analysis to finish" }).toMatch(/completed|none/);
}

// Failures the walkthrough provokes deliberately: the silent session-refresh probe on the sign-in page (no session yet)
// and the two invalid SBOM uploads. Anything else is a failure of the test.
const ALLOWED_FAILURES: [number, RegExp][] = [
  [401, /\/api\/v1\/auth\/refresh$/],
  [422, /\/api\/v1\/sbom\/documents\?.*file_name=invalid-(truncated\.cdx|cyclonedx-1\.2)\.json$/],
];

test("Phase 1-3 integrated workflow (demonstration)", async ({ page: p, browser }) => {
  const errors: string[] = [];
  const failed: { status: number; url: string }[] = [];
  const foreign: string[] = [];
  const APP = process.env.DEMO_APP_URL as string;
  const watch = (page: Page) => {
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("request", (r) => { if (!r.url().startsWith(`${APP}/`) && !r.url().startsWith(`${API}/`) && !r.url().startsWith("data:")) foreign.push(r.url()); });
    page.on("response", (r) => { if (r.status() >= 400) failed.push({ status: r.status(), url: r.url() }); });
  };
  watch(p);
  const api = await apiAs("analyst");

  await test.step("1 sign in as the analyst; dashboard", async () => {
    await signIn(p, "analyst");
    await go(p, "#/dashboard");
    await expect(p.getByRole("main")).toBeVisible();
    await snap(p, "dashboard-before");
  });

  await test.step("2 organisation registry: Docker Hub, anonymous, allowed by the operator", async () => {
    await go(p, "#/container-registries");
    const table = p.getByRole("table", { name: "Container registries" });
    await expect(table.getByText("docker.io")).toBeVisible();
    await snap(p, "registries");
  });

  await test.step("3 registered container image -> scan through the worker", async () => {
    await go(p, "#/container-images");
    await expect(p.getByRole("table", { name: "Container images" }).getByText("docker.io/library/debian:12-slim")).toBeVisible();
    await snap(p, "images-list");
    await go(p, `#/container-images/${DEBIAN}`);
    const before = await image(api);
    await p.getByRole("button", { name: "Scan image" }).click();
    await expect(p.getByText(/Scan queued/)).toBeVisible();
    await snap(p, "scan-queued");
    await expect.poll(async () => (await image(api)).results?.length ?? 0,
                      { timeout: 180_000, intervals: [2_000], message: "scan result" }).toBe((before.results?.length ?? 0) + 1);
    await p.getByRole("button", { name: "Refresh" }).click();
    await expect(p.getByText("Import pending")).toBeVisible();
    await expect(p.getByText("syft-image 1.57.2")).toBeVisible();
    await snap(p, "scan-completed-import-pending");
  });

  await test.step("4 import the image SBOM and analyse", async () => {
    await p.getByRole("button", { name: "Import SBOM and analyse" }).click();
    await expect(p.getByText(/Image SBOM imported/)).toBeVisible({ timeout: 120_000 });
    await analysisIdle(api);
    const detail = await image(api);
    expect(detail.current_digest).toBe("sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f");
    expect(detail.component_count).toBeGreaterThan(80);
    await p.getByRole("button", { name: "Refresh" }).click();
    await expect(p.getByText(/sha256:311f7a19/).first()).toBeVisible();
    await snap(p, "sbom-imported-digest");
  });

  await test.step("5 image vulnerabilities: dpkg matching, KEV, risk order, no false match", async () => {
    await p.getByRole("tab", { name: "Vulnerabilities", exact: true }).click();
    const vulns = p.getByRole("table", { name: "Image vulnerabilities" });
    await expect(vulns.getByText("CVE-2099-3001")).toBeVisible({ timeout: 60_000 });
    for (const id of ["CVE-2099-3002", "CVE-2099-3003", "CVE-2099-3004", "CVE-2099-3006"]) await expect(vulns.getByText(id)).toBeVisible();
    await expect(vulns.getByText("CVE-2099-3005")).toHaveCount(0);                 // adduser 3.134 is above the fix
    await expect(vulns.locator("tbody tr").first().getByText("CVE-2099-3001")).toBeVisible();
    await expect(vulns.locator("tbody tr").first().getByText("KEV")).toBeVisible();
    await snap(p, "image-vulnerabilities");
  });

  await test.step("6 image SBOM document and component inventory", async () => {
    await p.getByRole("tab", { name: "Overview", exact: true }).click();
    await p.getByRole("button", { name: "Image SBOM" }).click();
    await expect(p).toHaveURL(/#\/sbom-documents\//);
    await snap(p, "image-sbom-document");
    await p.getByRole("tab", { name: "Components" }).click();
    await snap(p, "image-sbom-components");
    await go(p, "#/sbom-inventory?q=apt");
    await expect(p.getByText(/pkg:deb\/debian\/apt@2\.6\.2/).first()).toBeVisible({ timeout: 30_000 });
    await snap(p, "inventory-search");
    await p.getByText(/pkg:deb\/debian\/apt@2\.6\.2/).first().click();
    await expect(p.getByText("2.6.2").first()).toBeVisible();
    await snap(p, "component-detail");
  });

  await test.step("7 manual SBOM upload (CycloneDX 1.6, eight ecosystems) and meaningful refusals", async () => {
    await go(p, "#/sbom-documents");
    await p.getByRole("button", { name: "Upload SBOM" }).first().click();
    const dialog = p.getByRole("dialog", { name: "Upload SBOM" });
    await expect(dialog).toBeVisible();
    await p.getByTestId("sbom-file-input").setInputFiles(fresh("payments-portal.cdx.json"));
    await snap(p, "upload-selected");
    await p.getByRole("button", { name: "Upload and import" }).click();
    await expect(dialog.getByText(/imported|completed|validated/i).first()).toBeVisible({ timeout: 60_000 });
    await snap(p, "upload-success");
    for (const bad of ["invalid-truncated.cdx.json", "invalid-cyclonedx-1.2.json"]) {
      const another = dialog.getByRole("button", { name: "Upload another" });
      if (await another.isVisible()) await another.click();
      await p.getByTestId("sbom-file-input").setInputFiles(file(bad));
      await p.getByRole("button", { name: "Upload and import" }).click();
      await expect(dialog.getByText(/not valid|invalid|unsupported|not supported|malformed|rejected|failed/i).first()).toBeVisible({ timeout: 60_000 });
      await snap(p, `upload-refused-${bad.replace(/\.[a-z.]+$/, "")}`);
    }
    await dialog.getByRole("button", { name: "Close" }).last().click();
    await expect(p.getByText("payments-portal").first()).toBeVisible();
    await snap(p, "documents-list");
  });

  await test.step("8 run analysis; project vulnerabilities across ecosystems, PURL and CPE matching", async () => {
    await go(p, "#/sbom-vulnerabilities");
    await analysisIdle(api);
    const latestId = async () => (await (await api.get("/api/v1/sbom/vulnerability-analyses/latest",
                                                         { params: { project_id: P } })).json()).latest_completed?.id ?? null;
    const previous = await latestId();
    await expect(p.getByRole("button", { name: "Run analysis" })).toBeEnabled({ timeout: 30_000 });
    await p.getByRole("button", { name: "Run analysis" }).click();
    const dialog = p.getByRole("alertdialog", { name: "Run vulnerability analysis?" });
    await expect(dialog).toBeVisible();
    await snap(p, "run-analysis-confirm");
    await dialog.getByRole("button", { name: "Run analysis" }).click();
    await expect.poll(latestId, { timeout: 300_000, intervals: [2_000], message: "a new completed analysis" }).not.toBe(previous);
    await p.reload();
    for (const id of ["CVE-2099-4001", "CVE-2099-4003", "CVE-2099-4004", "CVE-2099-4005", "CVE-2099-4006", "CVE-2099-4007",
                      "CVE-2099-4008", "CVE-2099-4009", "CVE-2099-4100", "CVE-2099-3001"]) {
      await expect(p.getByText(id).first(), id).toBeVisible({ timeout: 60_000 });
    }
    await expect(p.getByText("CVE-2099-4002")).toHaveCount(0);                     // express 4.19.2 is above the fix
    await snap(p, "project-vulnerabilities");
  });

  await test.step("9 vulnerability detail: CVSS, KEV, EPSS, affected components", async () => {
    await go(p, "#/sbom-vulnerabilities/CVE-2099-4001");
    await expect(p.getByRole("heading", { name: "CVE-2099-4001" })).toBeVisible();
    await snap(p, "vulnerability-detail-lodash");
    await go(p, "#/sbom-vulnerabilities/CVE-2099-4100");
    await expect(p.getByRole("heading", { name: "CVE-2099-4100" })).toBeVisible();
    await snap(p, "vulnerability-detail-cpe");
  });

  await test.step("10 VEX: OpenVEX and CycloneDX VEX imported; review; analyst decision; supersession", async () => {
    await go(p, "#/sbom-vex");
    for (const name of ["vex-debian-v1.openvex.json", "vex-payments-portal.cdx-vex.json", "vex-debian-v2-supersedes.openvex.json"]) {
      await p.getByRole("button", { name: "Upload VEX" }).click();
      const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
      await dialog.getByLabel("VEX file").setInputFiles(fresh(name));
      await dialog.getByRole("button", { name: "Upload and validate" }).click();
      await expect(dialog).toHaveCount(0, { timeout: 120_000 });             // closes itself when the import completed
      const docDialog = p.getByRole("dialog", { name: name });
      await expect(docDialog).toBeVisible({ timeout: 30_000 });               // the imported document opens
      await snap(p, `vex-imported-${name.replace(/\.json$/, "")}`);
      await docDialog.getByRole("button", { name: "Close" }).last().click();
      await expect(docDialog).toHaveCount(0);
    }
    await p.reload();
    await snap(p, "vex-documents");
    await p.getByRole("tab", { name: "Review", exact: true }).click();
    await expect(p.getByText("CVE-2099-3003").first()).toBeVisible({ timeout: 60_000 });
    await snap(p, "vex-review");
  });

  await test.step("11 promote image vulnerabilities to findings (one finding per component and asset, never twice)", async () => {
    // Confirmed image matches in risk order. The demo database is reused between runs: a match promoted earlier must
    // show its finding and must not offer a second promotion; the first one not yet promoted is promoted now.
    const candidates: [string, string][] = [["CVE-2099-3001", "apt 2.6.2"], ["CVE-2099-3001", "libapt-pkg6.0 2.6.2"],
                                            ["CVE-2099-3002", "libc6 2.36-9+deb12u14"], ["CVE-2099-3004", "tar 1.34+dfsg-1.2+deb12u1"],
                                            ["CVE-2099-3006", "perl-base 5.36.0-7+deb12u4"]];
    let promoted = false;
    for (const [cve, label] of candidates) {
      await go(p, `#/sbom-vulnerabilities/${cve}`);
      await expect(p.getByRole("heading", { name: cve })).toBeVisible();
      const title = p.getByText(`Finding Management · ${label}`, { exact: true });
      await expect(title).toBeVisible({ timeout: 30_000 });
      await title.click();
      const group = p.getByRole("group").filter({ has: title });
      const promote = group.getByRole("button", { name: "Promote to finding" });
      await expect(promote.or(group.getByRole("button", { name: "Open finding" })).first()).toBeVisible();   // expanded
      if (await promote.isVisible()) {
        await group.getByLabel("Reason (optional)").fill("Confirmed on the internet-facing payments image: track remediation.");
        await snap(p, "promote");
        await promote.click();
        await expect(p.getByText("Finding created in Finding Management.")).toBeVisible();
        await expect(group.getByRole("button", { name: "Promote to finding" })).toHaveCount(0);
        await snap(p, "promoted");
        await group.getByRole("button", { name: "Open finding" }).first().click();
        promoted = true;
        break;
      }
      await expect(group.getByRole("button", { name: "Open finding" }).first()).toBeVisible();   // already promoted
      await expect(promote).toHaveCount(0);                                                         // no duplicate
      await snap(p, `already-promoted-${cve}`);
    }
    expect(promoted, "a confirmed image match was promoted in this run").toBe(true);
    await expect(p).toHaveURL(/#\/vulnerabilities\//);
    await snap(p, "finding-detail");
  });

  await test.step("12 vulnerability management list and dashboard", async () => {
    await go(p, "#/vulnerabilities");
    await expect(p.getByText(/CVE-2099-3001|apt/).first()).toBeVisible({ timeout: 30_000 });
    await snap(p, "findings-list");
    await go(p, "#/dashboard");
    await p.waitForTimeout(3500);                                             // KPI count-up animation settles
    await snap(p, "dashboard-after");
  });

  await test.step("13 rescan: scan history and digests", async () => {
    await go(p, `#/container-images/${DEBIAN}`);
    const before = await image(api);
    await p.getByRole("button", { name: "Scan image" }).click();
    await expect.poll(async () => (await image(api)).results.length, { timeout: 180_000, intervals: [2_000] }).toBe(before.results.length + 1);
    await p.getByRole("button", { name: "Refresh" }).click();
    await p.getByRole("tab", { name: "Scan history", exact: true }).click();
    await expect(p.getByRole("table", { name: "Image scan results" }).locator("tbody tr")).toHaveCount(before.results.length + 1);
    await snap(p, "scan-history");
    await p.getByRole("tab", { name: "Digests", exact: true }).click();
    await expect(p.getByRole("table", { name: "Image digests" }).getByText("Current")).toHaveCount(1);
    await snap(p, "digests");
  });

  await test.step("14 exports: CSV, JSON, PDF", async () => {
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

  await test.step("15 organisation isolation: another organisation sees none of this", async () => {
    await p.getByRole("button", { name: "Sign out" }).click();
    await expect(p.getByRole("button", { name: "Sign out" })).toHaveCount(0, { timeout: 30_000 });
    await snap(p, "signed-out");
    const other = await browser.newContext();                   // a separate browser profile for the other organisation
    const q = await other.newPage();
    watch(q);
    await q.goto("/#/login");
    await q.getByLabel(/e-?mail/i).fill(SEED.users.admin_b.email);
    await q.locator("#login-password").fill(password("admin_b"));
    await q.getByRole("button", { name: "Sign in" }).click();
    await expect(q.getByRole("navigation").first()).toBeVisible({ timeout: 30_000 });
    await go(q, "#/container-images");
    await expect(q.getByRole("main")).toBeVisible();
    await expect(q.getByText("docker.io/library/debian:12-slim")).toHaveCount(0);
    await expect(q.getByText("Payments Platform Assessment")).toHaveCount(0);
    await snap(q, "isolation-org-b");
    await other.close();
    const b = await apiAs("admin_b");
    expect((await b.get(`/api/v1/container/images/${DEBIAN}`, { params: { project_id: P } })).status()).toBe(404);
    expect((await b.get(`/api/v1/sbom/vulnerabilities`, { params: { project_id: P } })).status()).toBe(404);
    await b.dispose();
  });

  // Every failed response must be one this walkthrough provokes on purpose; nothing else may fail or leave the API.
  const unexpected = failed.filter((f) => !ALLOWED_FAILURES.some(([status, re]) => f.status === status && re.test(f.url)));
  expect(unexpected, "unexpected failed responses").toEqual([]);
  expect(failed.filter((f) => f.status === 422).length, "the two invalid uploads were refused").toBe(2);
  expect(errors.filter((e) => !/^Failed to load resource: the server responded with a status of (401|422)\b/.test(e)),
         "browser console errors").toEqual([]);
  expect(foreign, "requests outside the demo app and API").toEqual([]);
  await api.dispose();
});
