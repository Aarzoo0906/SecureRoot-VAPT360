/**
 * Phase 1-3 remediation REAL browser checks (2026-12-07): D-03 project-level write controls, D-08 server-side image
 * list, D-09 file entries hidden from the component inventory, D-05 promotion for a further asset. No mocked API.
 * D-05 adds data to the Debian E2E project only (a new container asset, a one-component SBOM, an analysis and a
 * promotion); it never writes to Project A. Sessions are reused per role (session-reuse.ts, D-23).
 *
 * Runs AFTER phase3-container.real.spec.ts on the same environment (it relies on the scanned images and imported
 * SBOMs of Project A). Seed: the Debian end-to-end seed, which adds `analyst_ro` (a global ANALYST who is only a
 * VIEWER member of Project A and an ANALYST member of the other project). Every UI result is compared with what the
 * real API answers for the same user; nothing is hard-coded about the data except the seeded roles.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type APIRequestContext, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { apiSession, countBrowserSession, releaseSessions, roleContext, sessionStats } from "./session-reuse";

const API = process.env.P3B_API as string;
const APP = process.env.P3B_APP_URL as string;
type Who = "admin" | "analyst" | "viewer" | "analyst_ro" | "e2e_analyst";
interface Seed {
  users: Record<Who, { email: string; password_file: string }>;
  project_a: string; project_other: string; project_e2e: string; e2e_debian: string;
  assets: Record<"alpine" | "debian" | "rocky", string>;
}
const SEED: Seed = JSON.parse(readFileSync(process.env.P3B_SEED as string, "utf8"));
const password = (who: Who) => readFileSync(join(process.env.P3B_SECRETS as string, SEED.users[who].password_file), "utf8").trim();
const C = "/api/v1/container";

test.describe.configure({ mode: "serial" });
test.afterEach(() => releaseSessions());
test.afterAll(() => { console.log(`session reuse: ${JSON.stringify(sessionStats)}`); });   // counts only

interface Session { context: BrowserContext; page: Page; errors: string[]; foreign: string[] }

async function signIn(browser: Browser, who: Who, project: string, hash: string): Promise<Session> {
  // D-23: the role's latest session is restored when available (see session-reuse.ts); otherwise a real sign-in.
  const { context, restored } = await roleContext(browser, `p3r:${who}`, { viewport: { width: 1400, height: 900 } });
  const page = await context.newPage();
  const errors: string[] = [];
  const foreign: string[] = [];
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    const source = m.location().url;
    const isRefresh401 = /status of 401/.test(m.text()) && source.startsWith(`${API}/`) && new URL(source).pathname === "/api/v1/auth/refresh";
    if (!isRefresh401) errors.push(m.text());
  });
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("request", (r) => { const u = r.url(); if (/^https?:/.test(u) && !u.startsWith(APP) && !u.startsWith(`${API}/`)) foreign.push(u); });
  await page.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* blocked */ } }, project);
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

function expectClean(s: Session) {
  expect(s.errors, "console errors").toEqual([]);
  expect(s.foreign, "requests outside the test API").toEqual([]);
}

async function apiAs(who: Who): Promise<APIRequestContext> {
  return apiSession(API, `p3r:${who}`, SEED.users[who].email, password(who));
}

const go = (p: Page, hash: string) => p.evaluate((h) => { window.location.hash = h; }, hash);

// ---------------------------------------------------------------- D-03

test("D-03 write controls follow the effective project access; the backend still refuses", async ({ browser }) => {
  const ro = await apiAs("analyst_ro");
  const a = await ro.get(`/api/v1/projects/${SEED.project_a}`);
  const o = await ro.get(`/api/v1/projects/${SEED.project_other}`);
  expect([a.status(), (await a.json()).my_access]).toEqual([200, "read"]);
  expect([o.status(), (await o.json()).my_access]).toEqual([200, "write"]);
  const profile = (await (await ro.get("/api/v1/scan-profiles", { params: { module: "container" } })).json())
    .find((p: { is_enabled: boolean }) => p.is_enabled);
  const refused = await ro.post(`/api/v1/projects/${SEED.project_a}/scan-jobs`,
                                { data: { asset_id: SEED.assets.debian, profile_id: profile.id } });
  expect(refused.status(), "backend stays authoritative").toBe(403);

  // global analyst, project viewer: no write controls in Project A
  const s = await signIn(browser, "analyst_ro", SEED.project_a, `#/container-images/${SEED.assets.debian}`);
  await expect(s.page.getByRole("heading", { name: "debian base image" })).toBeVisible({ timeout: 30_000 });
  await expect(s.page.getByRole("button", { name: "Scan image" })).toHaveCount(0);
  await expect(s.page.getByRole("button", { name: "Import SBOM and analyse" })).toHaveCount(0);
  await go(s.page, "#/container-images");
  await expect(s.page.getByRole("cell", { name: "debian base image" })).toBeVisible({ timeout: 30_000 });
  await expect(s.page.getByRole("button", { name: "Scan", exact: true })).toHaveCount(0);
  await go(s.page, "#/sbom-documents");
  await expect(s.page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(s.page.getByRole("button", { name: "Upload SBOM" })).toHaveCount(0);
  await go(s.page, "#/sbom-vulnerabilities");
  await expect(s.page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(s.page.getByRole("button", { name: "Run analysis" })).toHaveCount(0);
  expectClean(s);
  await s.context.close();

  // the same user in the project where they are an analyst member: the write controls are there
  const w = await signIn(browser, "analyst_ro", SEED.project_other, "#/sbom-documents");
  await expect(w.page.getByRole("button", { name: "Upload SBOM" }).first()).toBeVisible({ timeout: 30_000 });
  expectClean(w);
  await w.context.close();

  // project analyst in Project A: write controls shown
  const an = await signIn(browser, "analyst", SEED.project_a, `#/container-images/${SEED.assets.debian}`);
  await expect(an.page.getByRole("button", { name: "Scan image" })).toBeVisible({ timeout: 30_000 });
  expectClean(an);
  await an.context.close();
});

// ---------------------------------------------------------------- D-08

test("D-08 image list: search, filters, sort and the findings column come from the server", async ({ browser }) => {
  const api = await apiAs("viewer");
  const list = async (params: Record<string, string>) => {
    const r = await api.get(`${C}/images`, { params: { project_id: SEED.project_a, ...params } });
    expect(r.status()).toBe(200);
    return r.json() as Promise<{ items: { name: string; findings: { open: number } }[]; total: number }>;
  };
  const all = await list({});
  // precondition (from the main suite's D2 promotion): at least one image has active findings, so the sort is meaningful
  expect(all.items.some((i) => i.findings.open > 0), "precondition: an image with active findings").toBe(true);
  const s = await signIn(browser, "viewer", SEED.project_a, "#/container-images");
  const requests: string[] = [];
  s.page.on("request", (r) => { if (r.url().startsWith(`${API}${C}/images?`)) requests.push(r.url()); });
  const table = s.page.getByRole("table");
  await expect(table.getByRole("row")).toHaveCount(all.items.length + 1, { timeout: 30_000 });
  await expect(table.getByRole("columnheader", { name: "Active findings" })).toBeVisible();

  await s.page.getByRole("searchbox", { name: "Search", exact: true }).fill("debian");
  const debian = await list({ q: "debian" });
  await expect(table.getByRole("row")).toHaveCount(debian.items.length + 1);
  for (const i of debian.items) await expect(table.getByRole("cell", { name: i.name })).toBeVisible();
  expect(requests.some((u) => new URL(u).searchParams.get("q") === "debian"), "search is sent to the server").toBe(true);

  await s.page.getByRole("button", { name: "Clear filters" }).click();
  await expect(table.getByRole("row")).toHaveCount(all.items.length + 1);
  await s.page.getByRole("searchbox", { name: "Search", exact: true }).fill("no-such-image-zzz");
  await expect(s.page.getByText("No images match these filters")).toBeVisible();
  await s.page.getByRole("button", { name: "Clear filters" }).click();

  // sorted by active findings (descending): the UI order equals the API order
  await s.page.getByLabel("Sort by", { exact: true }).selectOption("open_findings");
  await s.page.getByLabel("Order", { exact: true }).selectOption("desc");
  const sorted = await list({ sort: "open_findings", order: "desc" });
  await expect.poll(async () => (await table.getByRole("row").allInnerTexts()).slice(1).map((t) => t.split("\n")[0].trim()),
                    { timeout: 15_000 }).toEqual(sorted.items.map((i) => i.name));
  expect(sorted.items[0].findings.open, "the first row has the most active findings")
    .toBe(Math.max(...sorted.items.map((i) => i.findings.open)));
  // the findings column shows the API's count for that image
  const firstRow = table.getByRole("row").nth(1);
  await expect(firstRow).toContainText(String(sorted.items[0].findings.open));
  expectClean(s);
  await s.context.close();
});

// ---------------------------------------------------------------- D-09

test("D-09 inventory hides file entries by default; the option shows them; counts match the API", async ({ browser }) => {
  const api = await apiAs("viewer");
  const total = async (params: Record<string, string>) => {
    const r = await api.get("/api/v1/sbom/components", { params: { project_id: SEED.project_a, limit: "1", ...params } });
    expect(r.status()).toBe(200);
    return (await r.json()).total as number;
  };
  const packages = await total({});
  const withFiles = await total({ include_files: "true" });
  const filesOnly = await total({ component_type: "file" });
  expect(filesOnly, "the image SBOMs contain file entries").toBeGreaterThan(0);
  expect(withFiles).toBe(packages + filesOnly);

  const s = await signIn(browser, "viewer", SEED.project_a, "#/sbom-inventory");
  const summary = (n: number) => s.page.getByText(`${n} component version${n === 1 ? "" : "s"}`, { exact: true });
  await expect(summary(packages)).toBeVisible({ timeout: 30_000 });
  const box = s.page.getByLabel("Include file entries");
  await expect(box).not.toBeChecked();
  await box.check();
  await expect(summary(withFiles)).toBeVisible({ timeout: 30_000 });
  await expect(s.page).toHaveURL(/files=1/);
  // pagination over the larger set: the footer and the next page follow the API total
  const footer = s.page.getByRole("navigation", { name: "Pagination" });
  await expect(footer).toContainText(new RegExp(`of ${withFiles} components`));
  if (withFiles > packages) {
    const firstPage = await footer.innerText();
    await footer.getByRole("button", { name: "Next page" }).click();
    await expect(footer).not.toHaveText(firstPage);
    await expect(footer).toContainText(new RegExp(`of ${withFiles} components`));
    await expect(s.page).toHaveURL(/offset=\d+/);
  }
  await box.uncheck();
  await expect(summary(packages)).toBeVisible({ timeout: 30_000 });
  await expect(footer).toContainText(new RegExp(`of ${packages} components`));
  // no file entry on the packages-only page
  const types = (await s.page.getByRole("table").locator("tbody tr td:nth-child(3)").allInnerTexts()).map((t) => t.trim().toLowerCase());
  expect(types.length, "the packages-only page has rows").toBeGreaterThan(0);
  expect(types.filter((t) => t === "file"), "no file rows by default").toEqual([]);
  // an explicit file search still works
  await go(s.page, "#/sbom-inventory?type=file");
  await expect(summary(filesOnly)).toBeVisible({ timeout: 30_000 });
  await expect(s.page.getByLabel("Include file entries")).toBeChecked();
  await expect(s.page.getByLabel("Include file entries")).toBeDisabled();
  expectClean(s);
  await s.context.close();
});

// ---------------------------------------------------------------- D-05

test("D-05 a pair already promoted for one asset can be promoted for a further asset from the panel", async ({ browser }) => {
  // Data, in the Debian E2E project only (never Project A): a second container asset whose SBOM holds the SAME
  // util-linux binary component that the Debian E2E check promoted for the first asset (CVE-2099-0501, confirmed).
  // The pair is chosen from the API: promoted for the first asset and NOT blocked by an analyst VEX decision (the Debian
  // E2E recorded "not affected" for bsdutils, which correctly blocks promotion). Existing decisions are never changed.
  const P = SEED.project_e2e;
  const admin = await apiAs("admin");
  const analyst = await apiAs("e2e_analyst");
  type Comp = { name: string; version: string; purl: string | null; identity_key: string };
  let bsd: Comp | undefined;
  for (const name of ["libblkid1", "libmount1", "libuuid1", "mount", "util-linux", "util-linux-extra", "bsdutils"]) {
    const inv = await (await analyst.get("/api/v1/sbom/components", { params: { project_id: P, q: `pkg:deb/debian/${name}@`, limit: "10" } })).json();
    const c = inv.items.find((i: Comp) => String(i.purl).startsWith(`pkg:deb/debian/${name}@`));
    if (!c) continue;
    const e = await (await analyst.get("/api/v1/sbom/vulnerabilities/CVE-2099-0501/promotion",
                                       { params: { project_id: P, identity_key: c.identity_key } })).json();
    if (!e.blocked_by_vex && e.promotable && e.links.some((l: { asset_id: string }) => l.asset_id === SEED.e2e_debian)) { bsd = c; break; }
  }
  if (!bsd) throw new Error("precondition: no util-linux binary pair promoted for the first asset without an analyst VEX block");

  const tag = `d05-${Date.now()}`;
  const asset = await admin.post(`/api/v1/projects/${P}/assets`, { data: {
    name: `D-05 second image ${tag}`, asset_type: "container_image", target: `docker.io/library/debian:${tag}` } });
  expect(asset.status(), await asset.text()).toBe(201);
  const assetId = (await asset.json()).id as string;
  const bom = { bomFormat: "CycloneDX", specVersion: "1.5", serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
                components: [{ type: "library", "bom-ref": "c0", name: bsd.name, version: bsd.version, purl: bsd.purl }] };
  const up = await analyst.post("/api/v1/sbom/documents", { params: { project_id: P, asset_id: assetId, file_name: `${tag}.cdx.json` },
                                                         headers: { "Content-Type": "application/vnd.cyclonedx+json" }, data: JSON.stringify(bom) });
  expect(up.status(), await up.text()).toBe(201);
  const started = await analyst.post("/api/v1/sbom/vulnerability-analyses", { params: { project_id: P } });
  expect(started.status(), await started.text()).toBe(202);
  const analysisId = (await started.json()).analysis.id;
  await expect.poll(async () => {
    const a = (await (await analyst.get("/api/v1/sbom/vulnerability-analyses/latest", { params: { project_id: P } })).json()).analysis;
    return a?.id === analysisId ? a.status : `other ${a?.id}`;
  }, { timeout: 300_000, intervals: [2_000] }).toBe("completed");
  const middle = await (await analyst.get("/api/v1/sbom/vulnerabilities/CVE-2099-0501/promotion",
                                          { params: { project_id: P, identity_key: bsd.identity_key } })).json();
  const candidates: string[] = middle.candidate_assets.map((a: { id: string }) => a.id);
  expect(candidates, "both assets are candidates").toEqual(expect.arrayContaining([SEED.e2e_debian, assetId]));
  const linked = new Set<string>(middle.links.map((l: { asset_id: string }) => l.asset_id));
  const unlinked = candidates.filter((id) => !linked.has(id));
  expect(unlinked, "the new asset has no link yet").toContain(assetId);

  // UI: the panel keeps the existing link and offers ONLY the asset without one
  const s = await signIn(browser, "e2e_analyst", P, "#/sbom-vulnerabilities/CVE-2099-0501");
  const panel = s.page.locator("details", { has: s.page.locator("summary", { hasText: new RegExp(`Finding Management · ${bsd.name}\\s`) }) }); // not e.g. bsdutils-malformed-e2e
  await panel.locator("summary").click();
  await expect(panel.getByText("Linked findings")).toBeVisible({ timeout: 30_000 });
  await expect(panel.getByText("Promote for another asset")).toBeVisible();
  const select = panel.getByLabel("Asset of the finding");
  const offered = await select.locator("option").evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value).filter(Boolean));
  expect(offered.sort(), "exactly the assets without a link are offered").toEqual([...unlinked].sort());
  expect(offered, "the already-linked asset is not offered again").not.toContain(SEED.e2e_debian);
  await expect(panel.getByRole("button", { name: "Promote to finding" })).toBeDisabled();      // an explicit choice is required
  await select.selectOption(assetId);
  await panel.getByRole("button", { name: "Promote to finding" }).click();
  // exact text: a transient "Loading…" status region also exists while the panel refetches
  await expect(panel.getByRole("status").filter({ hasText: "Finding created in Finding Management." })).toBeVisible({ timeout: 30_000 });
  const after = await (await analyst.get("/api/v1/sbom/vulnerabilities/CVE-2099-0501/promotion",
                                         { params: { project_id: P, identity_key: bsd.identity_key } })).json();
  expect(after.links.map((l: { asset_id: string }) => l.asset_id)).toEqual(expect.arrayContaining([SEED.e2e_debian, assetId]));
  if (unlinked.length === 1) {
    // every candidate asset is now linked: the form is gone
    await expect(panel.getByText("Promote for another asset")).toHaveCount(0);
    await expect(panel.getByRole("button", { name: "Promote to finding" })).toHaveCount(0);
  } else {
    // the just-linked asset dropped out of the remaining choices
    const remaining = await select.locator("option").evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value).filter(Boolean));
    expect(remaining).not.toContain(assetId);
  }
  const second = after.links.find((l: { asset_id: string }) => l.asset_id === assetId);
  expect(second.finding.title).toBe(`CVE-2099-0501 in ${bsd.name} ${bsd.version}`);          // D-07: binary version in the title
  expectClean(s);
  await s.context.close();
});
