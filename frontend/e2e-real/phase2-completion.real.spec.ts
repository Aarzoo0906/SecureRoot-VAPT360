/**
 * Phase 2 completion against the REAL backend (same isolated API, disposable database, vapt360_app under RLS and
 * VEX seed as e2e-real/vex.real.spec.ts; all three module flags on). No route is mocked; the API (same user, same
 * database) is the oracle.
 *
 * Workflow: open the project's vulnerability analysis -> prioritise by contextual risk -> open a vulnerability ->
 * read its per-component risk -> promote the confirmed match to Finding Management (choosing the project asset,
 * because the seeded SBOM has none) -> the finding exists once, a repeated promotion changes nothing -> the finding
 * shows its SBOM evidence -> an analyst decision appears as the effective VEX status in the list -> a viewer can read
 * but never promote.
 *
 * Runs after vex.real.spec.ts on the same database: that suite records an analyst decision "not_affected" for
 * CVE-2099-0001 / p2b-lodash, so THAT pair must be refused (blocked by the analyst decision), while CVE-2099-0002 /
 * p2b-left-pad - which only has an imported, unreviewed "fixed" statement - must stay promotable (imported statements
 * never block or suppress anything).
 */
import { expect as baseExpect, test, type Browser, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { API, apiAs, APP, expectOnlyBackend, type Traffic } from "./support";

const expect = baseExpect.configure({ timeout: 20_000 });
interface VexSeed {
  users: Record<string, { email: string; password: string; id: string }>;
  project_a: string; lodash_key: string; leftpad_key: string;
}
const SEED: VexSeed = JSON.parse(readFileSync(process.env.CP4B_CREDENTIALS as string, "utf8"));
const CVE = "CVE-2099-0001";
const CVE2 = "CVE-2099-0002";                                  // p2b-left-pad: confirmed, only an imported statement

interface Session { page: Page; traffic: Traffic; console: string[]; close: () => Promise<void> }

async function signInTo(browser: Browser, who: string, hash: string): Promise<Session> {
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 } });
  const page = await context.newPage();
  await page.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, SEED.project_a);
  const traffic: Traffic = { requests: [], responses: [] };
  const console: string[] = [];
  page.on("request", (r) => { if (!r.url().startsWith(APP)) traffic.requests.push({ method: r.method(), url: r.url() }); });
  page.on("response", (r) => { if (!r.url().startsWith(APP)) traffic.responses.push({ method: r.request().method(), url: r.url(), status: r.status() }); });
  page.on("console", (m) => { if (m.type() === "error") console.push(m.text()); });
  page.on("pageerror", (e) => console.push(`pageerror: ${e.message}`));
  await page.goto(`/${hash}`);
  await page.getByLabel(/e-?mail/i).fill(SEED.users[who].email);
  await page.locator("#login-password").fill(SEED.users[who].password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("navigation").first()).toBeVisible({ timeout: 30_000 });
  return { page, traffic, console, close: () => context.close() };
}

const functionalErrors = (s: Session) => s.console.filter((t) => !/^Failed to load resource: the server responded with a status of (401|403|404|409|422)/.test(t));

test.describe.serial("Phase 2 completion (real backend)", () => {
  let assetId = "";

  test("the list is prioritised by contextual risk with the real SQL ranking", async ({ browser }) => {
    const s = await signInTo(browser, "analyst", `#/sbom-vulnerabilities?project_id=${SEED.project_a}`);
    const p = s.page;
    const table = p.getByRole("table", { name: "Project vulnerabilities" });
    await expect(table.getByRole("row").filter({ hasText: CVE })).toBeVisible();
    await p.getByLabel("Sort by", { exact: true }).selectOption("risk");
    await expect(p).toHaveURL(/sort=risk/);
    const api = await apiAs("analyst");
    const oracle = await (await api.get(`/api/v1/sbom/vulnerabilities?project_id=${SEED.project_a}&sort=risk&limit=50`)).json();
    await expect.poll(async () => (await table.getByRole("row").allInnerTexts()).slice(1).map((t) => t.split(/\s+/)[0]))
      .toEqual(oracle.items.map((i: { canonical_id: string }) => i.canonical_id));
    const top = oracle.items.find((i: { canonical_id: string }) => i.canonical_id === CVE);
    expect(top.risk.level).toBeTruthy();
    expect(s.traffic.requests.some((r) => r.url.includes("/sbom/vulnerabilities?") && r.url.includes("sort=risk"))).toBe(true);
    expectOnlyBackend(s.traffic);
    expect(functionalErrors(s)).toEqual([]);
    await api.dispose();
    await s.close();
  });

  test("an analyst promotes the confirmed match once; a repeat changes nothing; the finding shows its SBOM evidence", async ({ browser }) => {
    const admin = await apiAs("admin");
    const tag = Date.now().toString(36);
    const created = await admin.post(`/api/v1/projects/${SEED.project_a}/assets`, {
      data: { name: `p2c storefront ${tag}`, asset_type: "domain", target: `p2c-store-${tag}.example.com`, criticality: "high",
              exposure: "internet_facing" } });
    expect(created.status(), await created.text()).toBe(201);
    assetId = (await created.json()).id;
    await admin.dispose();

    const api = await apiAs("analyst");
    // The pair an analyst decided "not_affected" (vex.real.spec.ts) is refused, in the API and in the UI.
    const blocked = await (await api.get(`/api/v1/sbom/vulnerabilities/${CVE}/promotion?project_id=${SEED.project_a}&identity_key=${SEED.lodash_key}`)).json();
    expect(blocked.vex.effective_source).toBe("analyst");
    expect(blocked.blocked_by_vex).toBe(true);
    const refused = await api.post(`/api/v1/sbom/vulnerabilities/${CVE}/promote?project_id=${SEED.project_a}`,
                                   { data: { identity_key: SEED.lodash_key, asset_id: assetId } });
    expect(refused.status()).toBe(409);
    expect((await refused.json()).detail.code).toBe(`vex_decision_${blocked.vex.effective_status}`);

    const s = await signInTo(browser, "analyst", `#/sbom-vulnerabilities/${CVE2}`);
    const p = s.page;
    await expect(p.getByRole("heading", { name: CVE2 })).toBeVisible();
    await expect(p.getByRole("list", { name: "Contextual risk by component" })).toBeVisible();
    await p.getByText("Finding Management · p2b-left-pad 1.3.0").click();
    await p.getByLabel("Asset of the finding").selectOption(assetId);
    await p.getByRole("button", { name: "Promote to finding" }).click();
    await expect(p.getByText("Finding created in Finding Management.")).toBeVisible();

    const eligibility = await (await api.get(`/api/v1/sbom/vulnerabilities/${CVE2}/promotion?project_id=${SEED.project_a}&identity_key=${SEED.leftpad_key}`)).json();
    expect(eligibility.links).toHaveLength(1);
    expect(eligibility.links[0].link_kind).toBe("promoted");
    expect(eligibility.vex.effective_source).toBe("none");                 // only an imported statement: never effective
    const again = await api.post(`/api/v1/sbom/vulnerabilities/${CVE2}/promote?project_id=${SEED.project_a}`,
                                 { data: { identity_key: SEED.leftpad_key, asset_id: assetId } });
    expect(again.status()).toBe(200);
    expect((await again.json()).created).toBe(false);
    const findings = await (await api.get(`/api/v1/findings?project_id=${SEED.project_a}&limit=100`)).json();
    const sbomFindings = (findings.items ?? findings).filter((f: { scanner: string }) => f.scanner === "sbom-analysis");
    expect(sbomFindings).toHaveLength(1);

    // The promoted finding is an ordinary finding with its SBOM evidence on the Findings page.
    await p.getByRole("button", { name: "Open finding" }).first().click();
    await expect(p.getByText("SBOM evidence")).toBeVisible();
    await expect(p.getByText("Promoted from SBOM analysis")).toBeVisible();
    expectOnlyBackend(s.traffic);
    expect(functionalErrors(s)).toEqual([]);
    await api.dispose();
    await s.close();
  });

  test("an analyst decision becomes the effective VEX status in the list; imported statements never do", async ({ browser }) => {
    const api = await apiAs("analyst");
    const before = await (await api.get(`/api/v1/sbom/vulnerabilities?project_id=${SEED.project_a}&vex_state=not_affected`)).json();
    const decided = await api.post(`/api/v1/sbom/vex/decisions?project_id=${SEED.project_a}`, {
      data: { canonical_id: CVE, identity_key: SEED.lodash_key, status: "under_investigation" } });
    // A decision may already exist from the VEX suite (one per pair): either way the list must report the analyst status.
    expect([201, 409]).toContain(decided.status());
    const s = await signInTo(browser, "viewer", `#/sbom-vulnerabilities?project_id=${SEED.project_a}`);
    const row = s.page.getByRole("table", { name: "Project vulnerabilities" }).getByRole("row").filter({ hasText: CVE });
    const oracle = await (await api.get(`/api/v1/sbom/vulnerabilities?project_id=${SEED.project_a}&q=${CVE}`)).json();
    const vex = oracle.items[0].vex;
    expect(vex.decided).toBeGreaterThanOrEqual(1);
    await expect(row).toContainText(/\(analyst\)|Mixed decisions/);
    expect(before.items.every((i: { vex: { effective: string } }) => i.vex.effective !== "none")).toBe(true);
    expectOnlyBackend(s.traffic);
    await api.dispose();
    await s.close();
  });

  test("a viewer reads the risk and eligibility but is never offered a promotion; the API refuses it (403)", async ({ browser }) => {
    const s = await signInTo(browser, "viewer", `#/sbom-vulnerabilities/${CVE2}`);
    const p = s.page;
    await p.getByText("Finding Management · p2b-left-pad 1.3.0").click();
    await expect(p.getByRole("button", { name: "Open finding" }).first()).toBeVisible();        // the promoted finding is listed
    await expect(p.getByRole("button", { name: "Promote to finding" })).toHaveCount(0);
    const viewer = await apiAs("viewer");
    const refused = await viewer.post(`/api/v1/sbom/vulnerabilities/${CVE2}/promote?project_id=${SEED.project_a}`,
                                      { data: { identity_key: SEED.leftpad_key, asset_id: assetId } });
    expect(refused.status()).toBe(403);
    expect(s.traffic.requests.filter((r) => r.method === "POST" && r.url.includes("/promote"))).toEqual([]);
    expect(API).toBeTruthy();
    await viewer.dispose();
    await s.close();
  });
});
