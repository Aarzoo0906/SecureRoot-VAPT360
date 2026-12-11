/**
 * Phase 3 REAL browser acceptance: container image scanning end to end through the real frontend, the real API and
 * a real, isolated worker (Syft 1.57.2) pulling public Docker Hub images through a test egress proxy.
 *
 * Data: seeded by the operator (see playwright.p3.config.ts). Vulnerability data is SYNTHETIC (CVE-2099-*), built
 * from the real packages of the scanned images:
 *   CVE-2099-3001 apt (Debian)               confirmed, fixed version, KEV-listed, critical
 *   CVE-2099-3002 adduser (Debian)           must NOT match (installed >= fixed)
 *   CVE-2099-3003 base-files (Debian)        confirmed, no fix; used for VEX checks
 *   CVE-2099-3101 alpine-baselayout (Alpine) confirmed via apk ordering, high EPSS
 *   CVE-2099-3102 alpine-keys (Alpine)       must NOT match
 *   CVE-2099-3201 chkconfig (Rocky, rpm)     confirmed via rpm ordering
 *
 * The tests run serially and build on each other (scan -> import -> analysis -> VEX -> promotion -> exports).
 * Every page is checked for console errors; every browser request must go to the test API only.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type APIRequestContext, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { apiSession, countBrowserSession, releaseSessions, roleContext, sessionStats } from "./session-reuse";

const API = process.env.P3B_API as string;
const APP = process.env.P3B_APP_URL as string;
type Who = "admin" | "analyst" | "viewer" | "outsider" | "admin_b";
interface Seed {
  users: Record<Who, { email: string; password_file: string; id: string; role: string }>;
  org_a: string; org_b: string; project_a: string; project_other: string; project_b: string; project_a_name: string;
  assets: Record<"alpine" | "debian" | "rocky", string>; asset_b: string; images: Record<string, string>;
}
const SEED: Seed = JSON.parse(readFileSync(process.env.P3B_SEED as string, "utf8"));
const password = (who: Who) => readFileSync(join(process.env.P3B_SECRETS as string, SEED.users[who].password_file), "utf8").trim();
const P = SEED.project_a;
const C = "/api/v1/container";
interface Component { identity_key: string; purl: string | null }

test.describe.configure({ mode: "serial" });
test.afterEach(() => releaseSessions());
test.afterAll(() => { console.log(`session reuse: ${JSON.stringify(sessionStats)}`); });   // counts only

// ---------------------------------------------------------------- helpers

interface Session { context: BrowserContext; page: Page; errors: string[]; foreign: string[] }

async function signIn(browser: Browser, who: Who, hash = "#/dashboard", viewport = { width: 1400, height: 900 }): Promise<Session> {
  // D-23: the role's latest session is restored when available (see session-reuse.ts); otherwise a real sign-in.
  const { context, restored } = await roleContext(browser, `p3:${who}`, { viewport, acceptDownloads: true });
  const page = await context.newPage();
  const errors: string[] = [];
  const foreign: string[] = [];
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    // The only tolerated error: the page-load session probe POST /api/v1/auth/refresh answering 401 when the browser
    // has no session cookie (designed behaviour). Matched on the failing resource's exact URL path on the test API.
    const source = m.location().url;
    const isRefresh401 = /status of 401/.test(m.text()) && source.startsWith(`${API}/`) && new URL(source).pathname === "/api/v1/auth/refresh";
    if (!isRefresh401) errors.push(m.text());
  });
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("request", (r) => { const u = r.url(); if (/^https?:/.test(u) && !u.startsWith(APP) && !u.startsWith(`${API}/`)) foreign.push(u); });
  await page.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* blocked */ } }, P);
  await page.goto(`/${hash}`);
  const nav = page.getByRole("navigation").first();
  if (restored) {
    await expect(nav.or(page.locator("#login-password"))).toBeVisible({ timeout: 30_000 });
    if (await nav.isVisible()) {
      countBrowserSession("restored");
      return { context, page, errors, foreign };
    }
  }
  await page.getByLabel(/e-?mail/i).fill(SEED.users[who].email);
  await page.locator("#login-password").fill(password(who));
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(nav).toBeVisible({ timeout: 30_000 });
  countBrowserSession(restored ? "fallback" : "signIn");
  return { context, page, errors, foreign };
}

/** No console errors (expected 4xx from deliberate refusals are filtered by the caller's allow-list) and no foreign traffic. */
function expectClean(s: Session, allow: RegExp[] = []) {
  const unexpected = s.errors.filter((e) => !allow.some((a) => a.test(e)));
  expect(unexpected, "console errors").toEqual([]);
  expect(s.foreign, "requests outside the test API").toEqual([]);
}

const go = (p: Page, hash: string) => p.evaluate((h) => { window.location.hash = h; }, hash);

/** D-23: one API sign-in per role and token lifetime (cached bearer token, memory only). */
async function apiAs(who: Who): Promise<APIRequestContext> {
  return apiSession(API, `p3:${who}`, SEED.users[who].email, password(who));
}

async function image(api: APIRequestContext, key: keyof Seed["assets"]) {
  const r = await api.get(`${C}/images/${SEED.assets[key]}`, { params: { project_id: P } });
  expect(r.status()).toBe(200);
  return r.json();
}

interface ScanRef { id: string; status: string; error_message: string | null }
interface ImageState { latest_job: ScanRef | null; latest_result: { id: string; import_status: string } | null }

/** Wait until the image has a scan result created by THIS scan: a result id and a job id different from the state
 *  captured before the scan was queued (record identities, never clocks; previous runs' records never count). */
async function waitForScan(api: APIRequestContext, key: keyof Seed["assets"], before: ImageState) {
  let detail: ImageState | undefined;
  await expect.poll(async () => {
    detail = await image(api, key);
    const job = detail!.latest_job;
    if (job && job.id !== before.latest_job?.id && ["failed", "cancelled"].includes(job.status)) return `failed: ${job.error_message}`;
    const result = detail!.latest_result;
    return result && result.id !== before.latest_result?.id ? "done" : "waiting";
  // 4 s, not 5 s: polling at exactly uvicorn's 5 s keep-alive timeout reuses a socket the server is closing
  // (measured 2026-12-07: 3 ECONNRESET in 120 requests at 5,000 ms, 0 in 60 at 4,000 ms; Runs 8 and 9 failed so).
  }, { timeout: 420_000, intervals: [4_000] }).toBe("done");
  return detail!;
}

// Analysis lifecycle (backend app/modules/sbom_vulnerabilities): POST /vulnerability-analyses answers 202 {analysis}
// for a new analysis, 409 {"detail": "analysis_already_running"} when one is queued/running, 422/503 for other refusals
// and 429 at the rate limit (6 requests per user per 10 minutes; the UI's "Import SBOM and analyse" also counts).
// GET /vulnerability-analyses/latest is read-only: {analysis (most recently requested), latest_completed, ...}.
const ANALYSES = "/api/v1/sbom/vulnerability-analyses";
const ACTIVE = ["queued", "running"];
interface Analysis { id: string; status: string; error_code: string | null; latest_document_imported_at: string | null }

async function latestAnalysis(api: APIRequestContext): Promise<Analysis | null> {
  const r = await api.get(`${ANALYSES}/latest`, { params: { project_id: P } });
  expect(r.status(), "GET latest analysis").toBe(200);
  return (await r.json()).analysis;
}

/** Exactly ONE analysis request, then read-only polling to a terminal state. The completed analysis must cover the
 *  given SBOM documents: its latest_document_imported_at (newest import it saw) >= each document's imported_at, both
 *  database timestamps. Any other answer (429 included) fails; the request is never repeated. */
async function analyse(api: APIRequestContext, documentIds: string[]) {
  let required = 0;
  for (const id of documentIds) {
    const doc = await api.get(`/api/v1/sbom/documents/${id}`);
    expect(doc.status(), `SBOM document ${id}`).toBe(200);
    required = Math.max(required, Date.parse((await doc.json()).imported_at));
  }
  // 1. Read-only: let an analysis that is already queued/running (e.g. started by "Import SBOM and analyse") finish, so
  //    the single request below starts a new analysis over the current inventory.
  await expect.poll(async () => { const a = await latestAnalysis(api); return a && ACTIVE.includes(a.status) ? `active (${a.status})` : "idle"; },
                    { timeout: 300_000, intervals: [2_000], message: "earlier analysis to finish" }).toBe("idle");
  // 2. Exactly one request.
  const res = await api.post(ANALYSES, { params: { project_id: P } });
  const body = await res.json().catch(() => ({}));
  let id: string;
  if (res.status() === 202) {
    id = body.analysis.id;
  } else if (res.status() === 409) {
    expect(body.detail, "a 409 must mean an analysis is already running").toBe("analysis_already_running");
    const active = await latestAnalysis(api);
    expect(active !== null && ACTIVE.includes(active.status), "the 409 must be backed by a queued/running analysis").toBe(true);
    id = active!.id;
  } else {
    throw new Error(`analysis request answered HTTP ${res.status()}: ${JSON.stringify(body)}`);
  }
  // 3. Read-only polling until the analysis is terminal; it must stay the project's latest.
  let done: Analysis | null = null;
  await expect.poll(async () => {
    const a = await latestAnalysis(api);
    if (!a || a.id !== id) return `superseded by ${a?.id ?? "none"}`;
    if (a.status === "failed") return `failed (${a.error_code})`;
    if (a.status === "completed") { done = a; return "completed"; }
    return a.status;
  }, { timeout: 300_000, intervals: [2_000], message: `analysis ${id}` }).toBe("completed");
  // 4. It covers this test's imports (no stale analysis accepted).
  expect(Date.parse(done!.latest_document_imported_at ?? ""), "analysis covers the imported SBOMs").toBeGreaterThanOrEqual(required);
  return done!;
}

async function scanAndImportInUi(s: Session, key: keyof Seed["assets"], api: APIRequestContext) {
  const before: ImageState = await image(api, key);
  await go(s.page, `#/container-images/${SEED.assets[key]}`);
  await s.page.getByRole("button", { name: "Scan image" }).click();
  await expect(s.page.getByText(/Scan queued/)).toBeVisible();
  const detail = await waitForScan(api, key, before);
  expect(detail.latest_result!.import_status).toBe("pending");
  await s.page.getByRole("button", { name: "Refresh" }).click();
  await s.page.getByRole("button", { name: "Import SBOM and analyse" }).click();
  await expect(s.page.getByText(/Image SBOM imported/)).toBeVisible({ timeout: 120_000 });
  return image(api, key);
}

// ---------------------------------------------------------------- A. navigation and visibility

test("A1 every role signs in and sees Container Security; both pages load by navigation and by URL", async ({ browser }) => {
  for (const who of ["admin", "analyst", "viewer"] as const) {
    const s = await signIn(browser, who);
    const nav = s.page.getByRole("navigation").first();
    await expect(nav.getByText("Container Images")).toBeVisible();
    await expect(nav.getByText("Registries")).toBeVisible();
    await nav.getByText("Container Images").click();
    await expect(s.page.getByRole("main").getByRole("heading", { name: "Container Images", level: 2 })).toBeVisible();
    await expect(s.page.getByRole("table", { name: "Container images" })).toBeVisible();
    await s.page.goto(`/#/container-registries`);
    await expect(s.page.getByRole("main").getByRole("heading", { name: "Container Registries", level: 2 })).toBeVisible();
    await s.page.reload();
    await expect(s.page.getByRole("table", { name: "Container registries" })).toBeVisible();
    expectClean(s);
    await s.context.close();
  }
});

// ---------------------------------------------------------------- C. registries

test("C1 registry administration: validation, operator allowlist, roles, no credential material", async ({ browser }) => {
  const s = await signIn(browser, "admin", "#/container-registries");
  const table = s.page.getByRole("table", { name: "Container registries" });
  await expect(table.getByText("docker.io")).toBeVisible();
  await expect(table.getByText("Allowed by operator")).toBeVisible();
  await s.page.getByRole("button", { name: "Add registry" }).first().click();
  await s.page.getByLabel("Name").fill("Quay");
  await s.page.getByLabel("Registry host").fill("10.0.0.5");
  await s.page.getByLabel("Authentication").selectOption("secret_ref");
  await s.page.getByLabel("Secret name").fill("hunter2 password");
  await s.page.getByRole("button", { name: "Add registry" }).last().click();
  await expect(s.page.getByText(/public registry name/)).toBeVisible();
  await expect(s.page.getByText(/NAME of the operator's secret/)).toBeVisible();
  await s.page.getByLabel("Registry host").fill("quay.io");                    // valid, but not operator-allowed
  await s.page.getByLabel("Secret name").fill("quay-acme");
  await s.page.getByRole("button", { name: "Add registry" }).last().click();
  await expect(s.page.getByText(/registry_not_allowed_by_operator/)).toBeVisible();
  await s.page.getByRole("button", { name: "Cancel" }).click();
  // Edit: disable and re-enable the Docker Hub record.
  await table.getByRole("button", { name: "Edit docker.io" }).click();
  await s.page.getByLabel(/Enabled/).uncheck();
  await s.page.getByRole("button", { name: "Save" }).click();
  await expect(s.page.getByText("Registry updated.")).toBeVisible();
  await expect(table.getByText("Disabled")).toBeVisible();
  await table.getByRole("button", { name: "Edit docker.io" }).click();
  await s.page.getByLabel(/Enabled/).check();
  await s.page.getByRole("button", { name: "Save" }).click();
  await expect(table.getByText("Enabled", { exact: true })).toBeVisible();
  // No credential material anywhere in the browser.
  const storage = await s.page.evaluate(() => JSON.stringify({ ...window.localStorage }) + JSON.stringify({ ...window.sessionStorage }));
  expect(storage).not.toMatch(/password|hunter2|secret/i);
  expectClean(s, [/422|Unprocessable/]);
  await s.context.close();
  for (const who of ["analyst", "viewer"] as const) {
    const r = await signIn(browser, who, "#/container-registries");
    await expect(r.page.getByRole("table", { name: "Container registries" }).getByText("docker.io")).toBeVisible();
    await expect(r.page.getByRole("button", { name: "Add registry" })).toHaveCount(0);
    await expect(r.page.getByRole("button", { name: /Edit docker.io/ })).toHaveCount(0);
    const api = await apiAs(who);
    expect((await api.post(`${C}/registries`, { data: { name: "x", host: "docker.io" } })).status()).toBe(403);
    expectClean(r);
    await r.context.close();
  }
  const b = await apiAs("admin_b");
  const theirs = await (await b.get(`${C}/registries`)).json();
  expect(theirs.map((x: { name: string }) => x.name)).toEqual(["Docker Hub (org B)"]);   // org B sees only its own record
});

// ---------------------------------------------------------------- B. image registration

test("B1 container image registration validates references and canonicalises them", async ({ browser }) => {
  const s = await signIn(browser, "admin", "#/assets");
  await s.page.getByRole("button", { name: "Register asset" }).first().click();
  await s.page.getByLabel("Asset type").selectOption("container_image");
  await s.page.getByLabel("Asset name").fill("p3b registration check");
  for (const bad of ["https://ghcr.io/org/app:1", "GHCR.io/Org/App:1", "10.0.0.5/app:1", "localhost:5000/app:1", "ghcr.io/org/app:$(id)",
                     "ghcr.io/org/app@md5:abc"]) {
    await s.page.getByLabel("Image reference").fill(bad);
    await s.page.getByRole("button", { name: "Register asset" }).last().click();
    await expect(s.page.getByRole("dialog").getByText(/image reference|not allowed|lowercase|DNS name|sha256/i).first()).toBeVisible();
  }
  // A tag unique to this run, so the asset checked below can only be the one this test registers.
  const tag = `p3b-${Date.now()}`;
  const admin = await apiAs("admin");
  const assetsNow = async () => (await (await admin.get(`/api/v1/projects/${P}/assets`, { params: { limit: 200 } })).json()) as
    { target: string; asset_type: string }[];
  expect((await assetsNow()).filter((a) => a.target.endsWith(`:${tag}`))).toEqual([]);
  await s.page.getByLabel("Image reference").fill(`alpine:${tag}`);
  await s.page.getByRole("button", { name: "Register asset" }).last().click();
  await expect(s.page.getByText(`docker.io/library/alpine:${tag}`)).toBeVisible({ timeout: 20_000 });
  const created = (await assetsNow()).filter((a) => a.target.endsWith(`:${tag}`));
  expect(created.map((a) => [a.target, a.asset_type])).toEqual([[`docker.io/library/alpine:${tag}`, "container_image"]]);
  expectClean(s, [/422|Unprocessable/]);
  await s.context.close();
});

// ---------------------------------------------------------------- B/D. scanning, SBOM, correlation

test("B2 Alpine: real scan through the worker, SBOM import, analysis, apk matching", async ({ browser }) => {
  const api = await apiAs("analyst");
  const s = await signIn(browser, "analyst", "#/container-images");
  await expect(s.page.getByRole("table", { name: "Container images" }).getByText("docker.io/library/alpine:3.19")).toBeVisible();
  const detail = await scanAndImportInUi(s, "alpine", api);
  expect(detail.current_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(detail.component_count).toBeGreaterThan(10);
  await analyse(api, [detail.sbom_document_id]);
  await s.page.getByRole("tab", { name: "Vulnerabilities", exact: true }).click();
  const vulns = s.page.getByRole("table", { name: "Image vulnerabilities" });
  await expect(vulns.getByText("CVE-2099-3101")).toBeVisible({ timeout: 60_000 });
  await expect(vulns.getByText("CVE-2099-3102")).toHaveCount(0);              // installed >= fixed: no match
  await expect(vulns.getByText("CVE-2099-3001")).toHaveCount(0);              // Debian advisory never on Alpine
  await expect(vulns.getByText(/SYNTHETIC TEST ADVISORY/).first()).toBeVisible();
  expectClean(s);
  await s.context.close();
});

test("B3 Debian and Rocky: dpkg and rpm matching, KEV and risk ordering, digest and history", async ({ browser }) => {
  const api = await apiAs("analyst");
  const s = await signIn(browser, "analyst", "#/container-images");
  const debian = await scanAndImportInUi(s, "debian", api);
  const rocky = await scanAndImportInUi(s, "rocky", api);
  await analyse(api, [debian.sbom_document_id, rocky.sbom_document_id]);
  await go(s.page, `#/container-images/${SEED.assets.debian}/vulnerabilities`);
  const vulns = s.page.getByRole("table", { name: "Image vulnerabilities" });
  await expect(vulns.getByText("CVE-2099-3001")).toBeVisible({ timeout: 60_000 });
  await expect(vulns.getByText("CVE-2099-3003")).toBeVisible();
  await expect(vulns.getByText("CVE-2099-3002")).toHaveCount(0);
  const firstRow = vulns.locator("tbody tr").first();
  await expect(firstRow.getByText("CVE-2099-3001")).toBeVisible();           // critical + KEV + high criticality: top risk
  await expect(firstRow.getByText("KEV")).toBeVisible();
  await go(s.page, `#/container-images/${SEED.assets.rocky}/vulnerabilities`);
  await expect(s.page.getByRole("table", { name: "Image vulnerabilities" }).getByText("CVE-2099-3201")).toBeVisible({ timeout: 60_000 });
  // Rescan Alpine (same tag), relative to the state at the start of this step: exactly one more result, which is the
  // newest, with the same digest and no drift; the Digests tab still shows exactly one current digest.
  const before = await image(api, "alpine");
  await scanAndImportInUi(s, "alpine", api);
  const after = await image(api, "alpine");
  expect(after.current_digest).toBe(before.current_digest);
  expect(after.results.length).toBe(before.results.length + 1);
  expect(after.results[0].id).not.toBe(before.latest_result.id);
  expect(after.results[0].resolved_digest).toBe(before.current_digest);
  expect(after.results[0].digest_changed).toBe(false);
  await s.page.getByRole("tab", { name: "Scan history", exact: true }).click();
  const history = s.page.getByRole("table", { name: "Image scan results" });
  await expect(history.locator("tbody tr")).toHaveCount(before.results.length + 1);
  await expect(history.locator("tbody tr").first().getByText("Tag moved")).toHaveCount(0);
  await expect(history.getByText("Tag moved")).toHaveCount(0);
  await expect(s.page.getByRole("table", { name: "Container scan jobs" }).getByText("completed").first()).toBeVisible();
  await s.page.getByRole("tab", { name: "Digests", exact: true }).click();
  await expect(s.page.getByRole("table", { name: "Image digests" }).getByText("Current")).toHaveCount(1);
  expectClean(s);
  await s.context.close();
});

test("B4 image SBOM and component inventory are reachable from the image", async ({ browser }) => {
  const s = await signIn(browser, "viewer", `#/container-images/${SEED.assets.debian}`);
  await s.page.getByRole("button", { name: "Image SBOM" }).click();
  await expect(s.page).toHaveURL(/#\/sbom-documents\//);
  await expect(s.page.getByText(/components/i).first()).toBeVisible();
  await go(s.page, "#/sbom-inventory?q=pkg:deb/debian/apt@");
  await expect(s.page.getByText(/pkg:deb\/debian\/apt@/).first()).toBeVisible({ timeout: 30_000 });
  expectClean(s);
  await s.context.close();
});

// ---------------------------------------------------------------- D. VEX and Finding Management

test("D1 an imported VEX statement never silently closes anything; the analyst decision is what counts", async ({ browser }) => {
  const api = await apiAs("analyst");
  const inv = await (await api.get("/api/v1/sbom/components", { params: { project_id: P, q: "base-files" } })).json();
  const comp = inv.items.find((i: Component) => String(i.purl).startsWith("pkg:deb/debian/base-files@"));
  expect(comp, "base-files component from the Debian scan").toBeTruthy();
  const vex = { "@context": "https://openvex.dev/ns/v0.2.0", "@id": `https://example.test/p3b/vex/${Date.now()}`,
                author: "P3B synthetic vendor", timestamp: new Date().toISOString(), version: 1,
                statements: [{ vulnerability: { name: "CVE-2099-3003" }, products: [{ "@id": comp.purl }],
                               status: "not_affected", justification: "vulnerable_code_not_present" }] };
  const up = await api.post("/api/v1/sbom/vex/documents", { params: { project_id: P, file_name: "p3b-vex.json" },
                                                            headers: { "content-type": "application/json" }, data: JSON.stringify(vex) });
  expect(up.status()).toBe(202);
  const docId = (await up.json()).id;
  await expect.poll(async () => (await (await api.get(`/api/v1/sbom/vex/documents/${docId}`, { params: { project_id: P } })).json()).import_status,
                    { timeout: 120_000 }).toBe("completed");
  const s = await signIn(browser, "analyst", `#/container-images/${SEED.assets.debian}/vulnerabilities`);
  const row = s.page.getByRole("table", { name: "Image vulnerabilities" }).locator("tbody tr", { hasText: "CVE-2099-3003" });
  await expect(row).toBeVisible({ timeout: 60_000 });                         // still listed: a vendor statement is not a decision
  await expect(row.getByText(/not affected/i)).toHaveCount(0);                // effective status comes from analyst decisions only
  await row.click();
  await expect(s.page).toHaveURL(/#\/sbom-vulnerabilities\/CVE-2099-3003/);
  await expect(s.page.getByText(/not_affected|Not affected/).first()).toBeVisible({ timeout: 30_000 });   // the statement is shown as evidence
  expectClean(s);
  await s.context.close();
});

test("D2 promotion to Finding Management and navigation between image, vulnerability and finding", async ({ browser }) => {
  const api = await apiAs("analyst");
  const inv = await (await api.get("/api/v1/sbom/components", { params: { project_id: P, q: "pkg:deb/debian/apt@" } })).json();
  const apt = inv.items.find((i: Component) => String(i.purl).startsWith("pkg:deb/debian/apt@"));
  const promoted = await api.post("/api/v1/sbom/vulnerabilities/CVE-2099-3001/promote", { params: { project_id: P },
    data: { identity_key: apt.identity_key, asset_id: SEED.assets.debian } });
  expect([200, 201]).toContain(promoted.status());
  const findingId = (await promoted.json()).link.finding_id;
  const s = await signIn(browser, "analyst", `#/container-images/${SEED.assets.debian}/vulnerabilities`);
  const row = s.page.getByRole("table", { name: "Image vulnerabilities" }).locator("tbody tr", { hasText: "CVE-2099-3001" });
  await expect(row).toBeVisible({ timeout: 60_000 });
  await row.click();
  await expect(s.page).toHaveURL(/#\/sbom-vulnerabilities\/CVE-2099-3001/);
  await go(s.page, `#/vulnerabilities/${findingId}`);
  await expect(s.page.getByText(/CVE-2099-3001/).first()).toBeVisible({ timeout: 30_000 });
  await expect(s.page.getByText("Current: New", { exact: true })).toBeVisible();   // detail panel: status unchanged by any VEX import
  expectClean(s);
  await s.context.close();
});

// ---------------------------------------------------------------- E. exports and reports

test("E1 CSV, JSON and PDF exports match the selected image and digest", async ({ browser }) => {
  const api = await apiAs("analyst");
  const deb = await image(api, "debian");
  const s = await signIn(browser, "analyst", `#/container-images/${SEED.assets.debian}`);
  const [csv] = await Promise.all([s.page.waitForEvent("download"), s.page.getByRole("button", { name: "CSV" }).click()]);
  expect(csv.suggestedFilename()).toMatch(new RegExp(`^image-vulnerabilities-${deb.current_digest.slice(7, 19)}-.*\\.csv$`));
  const csvText = readFileSync(await csv.path() as string, "utf8");
  expect(csvText.split("\n")[0]).toContain("vulnerability,severity");
  expect(csvText).toContain("CVE-2099-3001");
  expect(csvText).not.toContain("CVE-2099-3101");                             // Alpine's vulnerability is not in Debian's export
  const [json] = await Promise.all([s.page.waitForEvent("download"), s.page.getByRole("button", { name: "JSON" }).click()]);
  const body = JSON.parse(readFileSync(await json.path() as string, "utf8"));
  expect(body.image.digest).toBe(deb.current_digest);
  expect(body.rows.some((r: { vulnerability: string; kev: boolean | null }) => r.vulnerability === "CVE-2099-3001" && r.kev === true)).toBe(true);
  const [pdf] = await Promise.all([s.page.waitForEvent("download", { timeout: 120_000 }), s.page.getByRole("button", { name: "PDF report" }).click()]);
  expect(pdf.suggestedFilename()).toMatch(/^VAPT360-Image-Report-.*\.pdf$/);
  expect(readFileSync(await pdf.path() as string).subarray(0, 4).toString()).toBe("%PDF");
  expectClean(s);
  await s.context.close();
  const v = await signIn(browser, "viewer", `#/container-images/${SEED.assets.debian}`);
  await expect(v.page.getByRole("button", { name: "CSV" })).toBeVisible();
  await expect(v.page.getByRole("button", { name: "PDF report" })).toHaveCount(0);
  expectClean(v);
  await v.context.close();
});

// ---------------------------------------------------------------- permissions and tenant isolation

test("P1 viewers are read-only; other projects and organisations see nothing", async ({ browser }) => {
  const v = await signIn(browser, "viewer", `#/container-images/${SEED.assets.alpine}`);
  await expect(v.page.getByRole("heading", { name: "alpine base image" })).toBeVisible();
  await expect(v.page.getByRole("button", { name: "Scan image" })).toHaveCount(0);
  await expect(v.page.getByRole("button", { name: "Import SBOM and analyse" })).toHaveCount(0);
  expectClean(v);
  await v.context.close();
  const alp = await image(await apiAs("analyst"), "alpine");
  const outsider = await apiAs("outsider");
  expect((await outsider.get(`${C}/images`, { params: { project_id: P } })).status()).toBe(404);
  const b = await apiAs("admin_b");
  expect((await b.get(`${C}/images/${SEED.assets.alpine}`, { params: { project_id: P } })).status()).toBe(404);
  expect((await b.post(`${C}/scan-results/${alp.latest_result.id}/import`, { params: { project_id: P } })).status()).toBe(404);
  expect((await b.get(`${C}/images/${SEED.assets.alpine}/vulnerabilities/export`, { params: { project_id: P } })).status()).toBe(404);
  const viewer = await apiAs("viewer");
  expect((await viewer.post(`${C}/scan-results/${alp.latest_result.id}/import`, { params: { project_id: P } })).status()).toBe(403);
});

// ---------------------------------------------------------------- F. responsive layouts

for (const [label, viewport] of [["tablet", { width: 1024, height: 900 }], ["small tablet", { width: 768, height: 1024 }],
                                 ["mobile", { width: 390, height: 844 }]] as const) {
  test(`F1 ${label} layout: no horizontal overflow, actions reachable`, async ({ browser }) => {
    const s = await signIn(browser, "analyst", "#/container-images", viewport);
    for (const hash of ["#/container-images", `#/container-images/${SEED.assets.debian}`, `#/container-images/${SEED.assets.debian}/vulnerabilities`,
                        "#/container-registries"]) {
      await go(s.page, hash);
      await s.page.waitForLoadState("networkidle");
      const overflow = await s.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow, `${hash} horizontal overflow`).toBeLessThanOrEqual(1);
    }
    await go(s.page, `#/container-images/${SEED.assets.debian}`);
    for (const name of ["Refresh", "Scan image", "CSV"]) await expect(s.page.getByRole("button", { name }).first()).toBeInViewport({ ratio: 0.5 });
    expectClean(s);
    await s.context.close();
  });
}

// ---------------------------------------------------------------- G. regression of Phase 1 and Phase 2 pages

test("G1 existing pages still load without errors", async ({ browser }) => {
  const s = await signIn(browser, "admin");
  for (const [hash, text] of [["#/dashboard", /Dashboard/], ["#/assets", /Assets/], ["#/authorizations", /Authorizations/],
                              ["#/scan-center", /Scan/], ["#/sbom-documents", /SBOM Documents/], ["#/sbom-inventory", /Component Inventory/],
                              ["#/sbom-vulnerabilities", /SBOM Vulnerabilities/], ["#/sbom-vex", /VEX/], ["#/vulnerabilities", /Vulnerabilities/],
                              ["#/reports", /Reports/]] as const) {
    await go(s.page, hash);
    // D-14: the top-bar title alone used to satisfy this check; now the title must be in the top bar AND the page's
    // own content (inside <main>) must have rendered a heading.
    await expect(s.page.locator("header").getByRole("heading", { name: text })).toBeVisible({ timeout: 30_000 });
    await expect(s.page.getByRole("main").getByRole("heading").first()).toBeVisible({ timeout: 30_000 });
  }
  expectClean(s);
  await s.context.close();
});
