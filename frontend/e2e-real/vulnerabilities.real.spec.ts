/**
 * SBOM Vulnerabilities (Phase 2A) against the REAL backend: FEATURE_SBOM_ENABLED=true and
 * FEATURE_SBOM_VULNERABILITIES_ENABLED=true on the isolated API (127.0.0.1:8010), a disposable PostgreSQL
 * database and the application role vapt360_app (RLS). No route is mocked.
 *
 * The operator's seed (CP4B_CREDENTIALS) provides, in Org A, project_vuln with a CycloneDX and an SPDX SBOM
 * uploaded through the real API, a synthetic OSV/NVD catalogue imported through the real CLI, findings naming
 * CVE-2099-0001 / CVE-2099-1070 and one completed analysis (65 vulnerabilities; stored NVD scores 0.0, 3.9,
 * 4.0, 7.0, 9.0, 9.8, 10.0 and unscored OSV records); project_failed with a completed analysis followed by a
 * failed one; users admin, analyst, viewer (members), outsider (Org A, project_b only) and admin_b (Org B,
 * project_c, which holds an Org B finding naming CVE-2099-0001).
 *
 * The API (same user, same database) is the oracle for what the UI must show.
 */
import { expect as baseExpect, test, type APIRequestContext, type Browser, type ConsoleMessage, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { API, apiAs, APP, expectOnlyBackend, type Traffic } from "./support";

const expect = baseExpect.configure({ timeout: 20_000 });

interface VulnSeed {
  users: Record<string, { email: string; password: string; id: string }>;
  org_a: string; org_b: string; project_vuln: string; project_vuln_name: string; project_failed: string; project_b: string; project_c: string;
  vuln_total: number; vuln_summary: Record<string, number>; vuln_bands: Record<string, string[]>; vuln_component_key: string;
}
const SEED: VulnSeed = JSON.parse(readFileSync(process.env.CP4B_CREDENTIALS as string, "utf8"));
const V = "/api/v1/sbom";

interface Session { page: Page; traffic: Traffic; console: string[]; close: () => Promise<void> }

/** A fresh context signed in through the real login form, with `project` selected on the first load only. */
async function signInTo(browser: Browser, who: string, hash: string, project: string): Promise<Session> {
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 } });
  const page = await context.newPage();
  await page.addInitScript((id) => {
    try { if (!window.sessionStorage.getItem("p2a.seeded")) { window.localStorage.setItem("vapt360.project_id", id); window.sessionStorage.setItem("p2a.seeded", "1"); } }
    catch { /* storage blocked */ }
  }, project);
  const traffic: Traffic = { requests: [], responses: [] };
  const console: string[] = [];
  page.on("request", (r) => { if (!r.url().startsWith(APP)) traffic.requests.push({ method: r.method(), url: r.url() }); });
  page.on("response", (r) => { if (!r.url().startsWith(APP)) traffic.responses.push({ method: r.request().method(), url: r.url(), status: r.status() }); });
  page.on("console", (m: ConsoleMessage) => { if (m.type() === "error") console.push(m.text()); });
  page.on("pageerror", (e) => console.push(`pageerror: ${e.message}`));
  await page.goto(`/${hash}`);
  await page.getByLabel(/e-?mail/i).fill(SEED.users[who].email);
  await page.locator("#login-password").fill(SEED.users[who].password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("navigation").first()).toBeVisible({ timeout: 30_000 });
  return { page, traffic, console, close: () => context.close() };
}

/** Console errors other than the browser's own "Failed to load resource" lines for expected 401/403/404 answers. */
const functionalErrors = (s: Session) => s.console.filter((t) => !/^Failed to load resource: the server responded with a status of (401|403|404)/.test(t));
const table = (p: Page) => p.getByRole("table", { name: "Project vulnerabilities" });
const row = (p: Page, id: string) => table(p).getByRole("row").filter({ hasText: id });
const vulnCalls = (s: Session) => s.traffic.requests.filter((r) => new URL(r.url).pathname === `${V}/vulnerabilities`).map((r) => new URL(r.url).searchParams);
const hashQuery = (p: Page) => new URLSearchParams(new URL(p.url()).hash.split("?")[1] ?? "");

async function list(api: APIRequestContext, params: Record<string, string>) {
  const res = await api.get(`${V}/vulnerabilities?${new URLSearchParams({ project_id: SEED.project_vuln, limit: "200", ...params })}`);
  expect(res.status()).toBe(200);
  return res.json();
}

test.describe.serial("SBOM Vulnerabilities against the real backend (analyst)", () => {
  let s: Session;
  let analyst: APIRequestContext;

  test.beforeAll(async ({ browser }) => {
    expect(API).toBe("http://127.0.0.1:8010");
    analyst = await apiAs("analyst" as never);
    s = await signInTo(browser, "analyst", "#/sbom-vulnerabilities", SEED.project_vuln);
  });
  test.afterAll(async () => { await s?.close(); await analyst?.dispose(); });

  test("dashboard: the real analysis summary, cards and rows", async () => {
    const p = s.page;
    await expect(p.getByRole("heading", { name: "SBOM Vulnerabilities", level: 2 })).toBeVisible();
    const page = await list(analyst, {});
    expect(page.total).toBe(SEED.vuln_total);
    const latest = await (await analyst.get(`${V}/vulnerability-analyses/latest?project_id=${SEED.project_vuln}`)).json();
    await expect(p.getByText(new RegExp(`${latest.latest_completed.component_count} components \\(${latest.latest_completed.unidentified_component_count} unidentified\\)`))).toBeVisible();
    for (const [label, value] of [["Vulnerabilities", page.summary.vulnerabilities], ["With a confirmed match", page.summary.with_confirmed],
                                  ["Probable only", page.summary.probable_only], ["Insufficient information only", page.summary.insufficient_only],
                                  ["Affected components", page.summary.affected_components]] as const) {
      const card = p.locator("section", { has: p.locator("p").getByText(label, { exact: true }) }).filter({ hasNot: p.locator("section") });
      await expect(card).toHaveCount(1);
      await expect(card.locator("p").nth(1)).toHaveText(String(value));
    }
    await expect(table(p).getByRole("row")).toHaveCount(51);
    await expect(p.getByText(`Showing 1–50 of ${SEED.vuln_total} vulnerabilities`)).toBeVisible();
    // CVE-2099-0001: confirmed by OSV (GHSA alias) and matched by NVD through a CPE; its displayed score is NVD's 9.8.
    await expect(row(p, "CVE-2099-0001")).toContainText("Critical");
    await expect(row(p, "CVE-2099-0001")).toContainText("9.8");
    await expect(row(p, "CVE-2099-0001")).toContainText("Confirmed");
    await expect(row(p, "CVE-2099-0001")).toContainText("NVD, OSV");
    expect(vulnCalls(s).every((q) => q.get("project_id") === SEED.project_vuln)).toBe(true);
    expectOnlyBackend(s.traffic);
  });

  for (const [band, label] of [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["unscored", "Not scored"]] as const) {
    test(`severity filter ${label}: the UI shows exactly the SQL-filtered rows with that band`, async () => {
      const p = s.page;
      await p.getByLabel("Severity").selectOption(band);
      await expect.poll(() => hashQuery(p).get("severity")).toBe(band);
      const expected = await list(analyst, { severity: band });
      expect(expected.items.map((i: { canonical_id: string }) => i.canonical_id).sort()).toEqual([...SEED.vuln_bands[band]].sort());
      expect(expected.items.every((i: { severity: string }) => i.severity === band)).toBe(true);    // display band = SQL band
      const shown = Math.min(expected.total, 50);
      await expect(table(p).getByRole("row")).toHaveCount(shown + 1);
      for (const item of expected.items.slice(0, Math.min(shown, 10))) await expect(row(p, item.canonical_id)).toContainText(label);
      expect(vulnCalls(s).at(-1)!.get("severity")).toBe(band);
      if (band === "low") {
        await expect(row(p, "CVE-2099-1001")).toContainText("0.0");                    // CVSS 0.0 is Low (and shown)
        await expect(row(p, "CVE-2099-1039")).toContainText("3.9");
      }
      if (band === "critical") await expect(row(p, "CVE-2099-1000")).toContainText("10.0");
      if (band === "high") await expect(row(p, "CVE-2099-1070")).toContainText("7.0");
      if (band === "medium") await expect(row(p, "CVE-2099-1040")).toContainText("4.0");
    });
  }

  test("CVSS 0.0 is never Unscored; Clear filters restores the full list", async () => {
    const p = s.page;
    expect(SEED.vuln_bands.unscored).not.toContain("CVE-2099-1001");
    await p.getByRole("button", { name: "Clear filters" }).click();
    await expect(table(p).getByRole("row")).toHaveCount(51);
    expect(hashQuery(p).get("severity")).toBeNull();
  });

  test("search and pagination use the persisted records; state lives in the URL", async () => {
    const p = s.page;
    await p.getByRole("button", { name: "Next page" }).click();
    await expect(p.getByText(`Showing 51–${SEED.vuln_total} of ${SEED.vuln_total} vulnerabilities`)).toBeVisible();
    expect(hashQuery(p).get("offset")).toBe("50");
    expect(vulnCalls(s).at(-1)!.get("offset")).toBe("50");
    await p.getByRole("searchbox", { name: "Search" }).fill("p2a-lodash");
    await expect.poll(() => hashQuery(p).get("q")).toBe("p2a-lodash");
    const expected = await list(analyst, { q: "p2a-lodash" });
    await expect(table(p).getByRole("row")).toHaveCount(expected.total + 1);
    await expect(row(p, "CVE-2099-0001")).toBeVisible();
    expect(Object.fromEntries(vulnCalls(s).at(-1)!)).toMatchObject({ project_id: SEED.project_vuln, q: "p2a-lodash", offset: "0" });
    expect(hashQuery(p).get("offset")).toBeNull();                                          // a new search starts on page 1
    await p.getByRole("button", { name: "Clear filters" }).click();                      // also empties the search box
    await expect(p.getByRole("searchbox", { name: "Search" })).toHaveValue("");
    await expect(table(p).getByRole("row")).toHaveCount(51);
    expectOnlyBackend(s.traffic);
  });

  test("detail: aliases, OSV and NVD records, severity, affected package, references, related findings", async () => {
    const p = s.page;
    await row(p, "CVE-2099-0001").click();
    await expect(p.getByRole("heading", { name: "CVE-2099-0001" })).toBeVisible();
    await expect(p.getByText(/Also known as: .*GHSA-2345-6789-cfgh/)).toBeVisible();
    await expect(p.getByRole("heading", { name: "OSV record" })).toBeVisible();
    await expect(p.getByRole("heading", { name: "NVD record" })).toBeVisible();
    await expect(p.getByText("<script>window.__p2a = 1</script>Plain-text advisory details.")).toBeVisible();
    expect(await p.evaluate(() => (window as unknown as { __p2a?: number }).__p2a)).toBeUndefined();
    await expect(p.getByText("9.8", { exact: true })).toBeVisible();                       // NVD CVSS 3.1 base score, as supplied
    await expect(p.getByText("p2a-lodash", { exact: true }).first()).toBeVisible();          // affected package (source data)
    // Phase 2 completion (hardening 12.3): example.org is not an allow-listed advisory host, so the backend marks the
    // reference untrusted and the UI shows it as plain text, never as a link (trusted hosts keep rel="noopener noreferrer").
    const detailApi = await (await analyst.get(`${V}/vulnerabilities/CVE-2099-0001?project_id=${SEED.project_vuln}`)).json();
    const refs = detailApi.records.flatMap((r: { references: { url: string; trusted: boolean }[] }) => r.references);
    expect(refs.find((x: { url: string }) => x.url === "https://example.org/p2a/advisory/0001")?.trusted).toBe(false);
    await expect(p.getByText("https://example.org/p2a/advisory/0001", { exact: true })).toBeVisible();
    await expect(p.getByRole("link", { name: "https://example.org/p2a/advisory/0001" })).toHaveCount(0);
    await expect(p.getByRole("link", { name: /javascript:/ })).toHaveCount(0);
    const matches = p.getByRole("list", { name: "Matched components" });
    await expect(matches.locator(":scope > li").filter({ hasText: "Confirmed match" })).toHaveCount(1);
    await expect(matches.getByText("Fixed in (OSV):")).toHaveCount(1);
    const api = await (await analyst.get(`${V}/vulnerabilities/CVE-2099-0001/findings?project_id=${SEED.project_vuln}`)).json();
    expect(api.items.map((f: { title: string }) => f.title).sort()).toEqual(["P2A finding p2a-f1", "P2A finding p2a-f2", "P2A finding p2a-f3"]);
    const related = p.getByRole("table", { name: "Related findings" });
    await expect(related.getByRole("row")).toHaveCount(api.items.length + 1);              // Org B's finding is not listed
    await expect(related.getByText("P2A finding p2a-fb")).toHaveCount(0);
    expectOnlyBackend(s.traffic);
  });

  test("component: the Vulnerabilities tab shows the match, its classification reason and the fixed version", async () => {
    const p = s.page;
    const confirmed = p.getByRole("list", { name: "Matched components" }).locator(":scope > li").filter({ hasText: "Confirmed match" });
    await confirmed.getByRole("button", { name: "Open component" }).click();
    await expect(p.getByRole("tab", { name: "Vulnerabilities" })).toHaveAttribute("aria-selected", "true");
    expect(new URL(p.url()).hash).toBe(`#/sbom-inventory/${SEED.vuln_component_key}/vulnerabilities`);
    await expect(p.getByText("Identified (PURL)")).toBeVisible();
    const list_ = p.getByRole("list", { name: "Vulnerability matches" });
    const match = list_.locator(":scope > li").filter({ hasText: "CVE-2099-0001" });
    await expect(match).toHaveCount(1);
    await expect(match).toContainText("Confirmed match");
    await expect(match).toContainText("Version inside an affected range");
    await expect(match).toContainText("Fixed in (OSV): 4.17.21");
    const api = await (await analyst.get(`${V}/components/${SEED.vuln_component_key}/vulnerabilities?project_id=${SEED.project_vuln}`)).json();
    expect(api.result.identification_status).toBe("identified");
    await expect(list_.locator(":scope > li")).toHaveCount(api.matches.length);
    expect(functionalErrors(s)).toEqual([]);
    expectOnlyBackend(s.traffic);
  });
});

test.describe.serial("Analysis lifecycle and roles against the real backend", () => {
  test("admin runs a real analysis: confirmation, observed states, completed and persisted", async ({ browser }) => {
    const admin = await apiAs("admin");
    const before = await (await admin.get(`${V}/vulnerability-analyses/latest?project_id=${SEED.project_vuln}`)).json();
    const s = await signInTo(browser, "admin", "#/sbom-vulnerabilities", SEED.project_vuln);
    const p = s.page;
    const statuses: string[] = [];
    p.on("response", async (r) => {
      if (new URL(r.url()).pathname === `${V}/vulnerability-analyses/latest`) {
        try { statuses.push((await r.json()).analysis?.status); } catch { /* body unavailable */ }
      }
    });
    await expect(table(p).getByRole("row")).toHaveCount(51);
    await p.getByRole("button", { name: "Run analysis" }).click();
    const dialog = p.getByRole("alertdialog");
    await expect(dialog.getByText("Run vulnerability analysis?")).toBeVisible();
    // Listen BEFORE clicking: a fast backend can answer before a listener registered after the click (race found
    // 2026-12-02 by the corrective re-run; the analysis had been created and completed, the response was missed).
    const postPromise = p.waitForResponse((r) => new URL(r.url()).pathname === `${V}/vulnerability-analyses` && r.request().method() === "POST");
    await dialog.getByRole("button", { name: "Run analysis" }).click();
    const post = await postPromise;
    expect(post.status()).toBe(202);
    const started = (await post.json()).analysis;
    expect(started.status).toBe("queued");
    await expect.poll(async () => (await (await admin.get(`${V}/vulnerability-analyses/latest?project_id=${SEED.project_vuln}`)).json()).latest_completed.id,
                      { timeout: 60_000 }).toBe(started.id);
    await expect(p.getByRole("button", { name: "Run analysis" })).toBeEnabled({ timeout: 30_000 });
    const after = await (await admin.get(`${V}/vulnerability-analyses/latest?project_id=${SEED.project_vuln}`)).json();
    expect(after.latest_completed.id).not.toBe(before.latest_completed.id);
    expect(after.latest_completed.component_count).toBe(before.latest_completed.component_count);
    expect((await list(admin, {})).total).toBe(SEED.vuln_total);                        // the new run persisted the same results
    test.info().annotations.push({ type: "observed /latest statuses", description: statuses.join(" → ") });
    expect(statuses.some((st) => st === "queued" || st === "running" || st === "completed")).toBe(true);
    expect(functionalErrors(s)).toEqual([]);
    expectOnlyBackend(s.traffic);
    await s.close();
    await admin.dispose();
  });

  test("a failed latest analysis is reported while the previous completed results stay visible", async ({ browser }) => {
    const s = await signInTo(browser, "admin", "#/sbom-vulnerabilities", SEED.project_failed);
    const p = s.page;
    await expect(p.getByText(/The latest analysis failed: The analysis failed\. Try again/)).toBeVisible();
    await expect(p.getByText(/Results below are from the last completed analysis/)).toBeVisible();
    await expect(row(p, "CVE-2099-0001")).toBeVisible();
    await expect(row(p, "CVE-2099-1070")).toBeVisible();
    expectOnlyBackend(s.traffic);
    await s.close();
  });

  test("viewer reads the results but is never offered Run analysis; the API refuses a viewer's start (403)", async ({ browser }) => {
    const s = await signInTo(browser, "viewer", "#/sbom-vulnerabilities", SEED.project_vuln);
    const p = s.page;
    await expect(table(p).getByRole("row")).toHaveCount(51);
    await expect(p.getByRole("button", { name: "Run analysis" })).toHaveCount(0);
    const viewer = await apiAs("viewer");
    expect((await viewer.post(`${V}/vulnerability-analyses?project_id=${SEED.project_vuln}`)).status()).toBe(403);
    await viewer.dispose();
    expect(functionalErrors(s)).toEqual([]);
    expectOnlyBackend(s.traffic);
    await s.close();
  });

  test("outsider (Org A, not a member) and Org B admin get 404 for every vulnerability route of project_vuln", async ({ browser }) => {
    const paths = [`${V}/vulnerabilities?project_id=${SEED.project_vuln}`, `${V}/vulnerabilities/CVE-2099-0001?project_id=${SEED.project_vuln}`,
                   `${V}/vulnerabilities/CVE-2099-0001/findings?project_id=${SEED.project_vuln}`,
                   `${V}/components/${SEED.vuln_component_key}/vulnerabilities?project_id=${SEED.project_vuln}`,
                   `${V}/vulnerability-analyses/latest?project_id=${SEED.project_vuln}`];
    for (const who of ["outsider", "admin_b"] as const) {
      const api = await apiAs(who as never);
      for (const path of paths) expect((await api.get(path)).status(), `${who} ${path}`).toBe(404);
      expect((await api.post(`${V}/vulnerability-analyses?project_id=${SEED.project_vuln}`)).status(), `${who} start`).toBe(404);
      const own = who === "outsider" ? SEED.project_b : SEED.project_c;                 // their own project works
      expect((await api.get(`${V}/vulnerability-analyses/latest?project_id=${own}`)).status()).toBe(200);
      await api.dispose();
    }
    // Org B's related findings never include Org A's: project_c has no analysis, so the CVE is "not found" there.
    const b = await apiAs("admin_b" as never);
    expect((await b.get(`${V}/vulnerabilities/CVE-2099-0001/findings?project_id=${SEED.project_c}`)).status()).toBe(404);
    await b.dispose();
    // The outsider's browser, pointed at project_vuln, never shows its data.
    const s = await signInTo(browser, "outsider", "#/sbom-vulnerabilities", SEED.project_vuln);
    await expect(s.page.getByRole("heading", { name: "SBOM Vulnerabilities", level: 2 })).toBeVisible();
    await expect(table(s.page)).toHaveCount(0);
    await expect(s.page.getByText("CVE-2099-0001")).toHaveCount(0);
    const leaked = s.traffic.responses.filter((r) => r.url.includes(SEED.project_vuln) && r.url.includes("/sbom/") && r.status === 200);
    expect(leaked).toEqual([]);
    expectOnlyBackend(s.traffic);
    await s.close();
  });
});
