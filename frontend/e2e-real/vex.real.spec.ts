/**
 * VEX (Phase 2B) against the REAL backend: FEATURE_SBOM_ENABLED, FEATURE_SBOM_VULNERABILITIES_ENABLED and
 * FEATURE_SBOM_VEX_ENABLED all true on the isolated API (127.0.0.1:8010), a disposable PostgreSQL database and the
 * application role vapt360_app (RLS). No route is mocked.
 *
 * Seed (CP4B_CREDENTIALS): Org A project_a with one CycloneDX SBOM (p2b-lodash 4.17.20, p2b-left-pad 1.3.0 and
 * p2b-openssl 3.0.11 for two architectures) and one completed analysis (OSV GHSA-2345-6789-cfgh = CVE-2099-0001
 * confirmed for p2b-lodash); a withdrawn OSV record and an NVD record with the same CVE; users admin, analyst,
 * viewer (members of project_a), outsider (Org A, project_b only) and admin_b (Org B, project_c, which holds the
 * same p2b-lodash version). VEX documents are uploaded here, through the UI.
 *
 * The API (same user, same database) is the oracle for what the UI must show.
 */
import { expect as baseExpect, test, type Browser, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { API, apiAs, APP, expectOnlyBackend, type Traffic } from "./support";

const expect = baseExpect.configure({ timeout: 20_000 });
interface VexSeed {
  users: Record<string, { email: string; password: string; id: string }>;
  project_a: string; project_b: string; project_c: string; lodash_key: string; leftpad_key: string;
}
const SEED: VexSeed = JSON.parse(readFileSync(process.env.CP4B_CREDENTIALS as string, "utf8"));
const V = "/api/v1/sbom/vex";
const CVE = "CVE-2099-0001";
const AUTHOR = "<img src=x onerror=\"window.__p2b=1\">Example Vendor";

const OPENVEX = JSON.stringify({
  "@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.com/vex/p2b-browser-1", author: AUTHOR,
  timestamp: "2099-01-10T00:00:00Z", version: 1,
  statements: [
    { vulnerability: { name: CVE }, products: [{ "@id": "pkg:npm/p2b-lodash@4.17.20" }], status: "not_affected",
      justification: "vulnerable_code_not_in_execute_path", impact_statement: "<script>window.__p2b=2</script>merge is never called" },
    { vulnerability: { name: "CVE-2099-0002" }, products: [{ "@id": "pkg:npm/p2b-left-pad@1.3.0" }], status: "fixed" },
    { vulnerability: { name: CVE }, products: [{ "@id": "pkg:npm/p2b-lodash" }], status: "under_investigation" },
    { vulnerability: { name: CVE }, products: [{ "@id": "pkg:deb/debian/p2b-openssl@3.0.11" }], status: "affected", action_statement: "upgrade" },
  ],
});
const CYCLONEDX_THIRD_PARTY = JSON.stringify({
  bomFormat: "CycloneDX", specVersion: "1.5", serialNumber: "urn:uuid:3b2f1c55-0000-4000-8000-000000000001", version: 1,
  metadata: { timestamp: "2099-01-11T00:00:00Z", manufacturer: { name: "Third Party Security" } },
  components: [{ type: "library", "bom-ref": "lodash", name: "p2b-lodash", version: "4.17.20", purl: "pkg:npm/p2b-lodash@4.17.20" }],
  vulnerabilities: [{ id: "GHSA-2345-6789-cfgh", analysis: { state: "exploitable", detail: "reachable" }, affects: [{ ref: "lodash" }] }],
});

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
const noXss = async (p: Page) => expect(await p.evaluate(() => (window as unknown as { __p2b?: number }).__p2b)).toBeUndefined();

async function uploadThroughUi(p: Page, name: string, content: string) {
  await p.getByRole("button", { name: "Upload VEX" }).click();
  const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
  await dialog.getByLabel("VEX file").setInputFiles({ name, mimeType: "application/json", buffer: Buffer.from(content) });
  await dialog.getByRole("button", { name: "Upload and validate" }).click();
  return dialog;
}

test.describe.serial("VEX enabled", () => {
  test("an analyst uploads OpenVEX and CycloneDX VEX; statements apply only by exact identity", async ({ browser }) => {
    expect(API).toBe("http://127.0.0.1:8010");
    const s = await signInTo(browser, "analyst", "#/sbom-vex");
    const p = s.page;
    await expect(p.getByRole("main").getByRole("heading", { name: "VEX", exact: true })).toBeVisible();
    await expect(p.getByTestId("vex-provenance").first()).toContainText("Provenance unverified");

    await uploadThroughUi(p, "vendor.openvex.json", OPENVEX);
    const docDialog = p.getByRole("dialog", { name: "vendor.openvex.json" });
    await expect(docDialog).toContainText(AUTHOR);                                  // shown as text
    const api = await apiAs("analyst");
    const docs = await (await api.get(`${V}/documents?project_id=${SEED.project_a}`)).json();
    expect(docs.total).toBe(1);
    const detail = await (await api.get(`${V}/documents/${docs.items[0].id}?project_id=${SEED.project_a}`)).json();
    expect(detail).toMatchObject({ provenance: "unverified", import_status: "completed", format: "openvex", statement_count: 4,
                                   correlation: { resolved: 2, unresolved: 1, ambiguous: 1 } });
    for (const [label, value] of [["Matched to a component", "2"], ["Unresolved", "1"], ["Ambiguous: not applied", "1"], ["Not in this project", "0"]]) {
      await expect(docDialog.locator("div", { has: p.getByText(label, { exact: true }) }).last()).toContainText(value);
    }
    await expect(docDialog).toContainText("The product identifier has no version");
    await expect(docDialog).toContainText("The identifier matches more than one component");
    await p.keyboard.press("Escape");

    // The exact same bytes again: refused as a duplicate, nothing new stored.
    const dup = await uploadThroughUi(p, "again.json", OPENVEX);
    // (Phase 2 completion: imports are asynchronous, so the message also covers a copy still being imported.)
    await expect(dup.getByRole("alert")).toContainText("This exact VEX document is already imported (or being imported) in this project.");
    await dup.getByRole("button", { name: "Cancel" }).click();
    // An invalid document is recorded as rejected, with its errors.
    const bad = await uploadThroughUi(p, "broken.json", JSON.stringify({ "@context": "https://openvex.dev/ns/v0.2.0", statements: [] }));
    await expect(bad.getByRole("alert")).toContainText("The document was rejected; nothing from it was applied.");
    await bad.getByRole("button", { name: "Cancel" }).click();
    // A CycloneDX VEX from another publisher that disagrees.
    await uploadThroughUi(p, "third-party.cdx.json", CYCLONEDX_THIRD_PARTY);
    await expect(p.getByRole("dialog", { name: "third-party.cdx.json" })).toContainText("CycloneDX 1.5");
    await p.keyboard.press("Escape");
    const all = await (await api.get(`${V}/documents?project_id=${SEED.project_a}`)).json();
    expect(all.items.map((d: { import_status: string }) => d.import_status).sort()).toEqual(["completed", "completed", "failed"]);
    await api.dispose();
    await noXss(p);
    expect(functionalErrors(s)).toEqual([]);
    expectOnlyBackend(s.traffic);
    await s.close();
  });

  test("review shows the conflict; an analyst decision becomes the effective status with history", async ({ browser }) => {
    const s = await signInTo(browser, "analyst", "#/sbom-vex?tab=review");
    const p = s.page;
    const table = p.getByRole("table", { name: "Vulnerability and component review" });
    // Trust policy (M1): the imported "fixed" statement for p2b-left-pad is advisory; nothing is effective until an analyst decides.
    const api0 = await apiAs("analyst");
    const lp = (await (await api0.get(`${V}/reconciliation?project_id=${SEED.project_a}&q=CVE-2099-0002`)).json())
      .items.find((x: { identity_key: string }) => x.identity_key === SEED.leftpad_key);
    expect(lp).toMatchObject({ vex_status: "fixed", effective_status: null, effective_source: "none", review_state: "awaiting_review",
                               match_class: "confirmed" });
    await api0.dispose();
    await expect(table.getByRole("row").filter({ hasText: "CVE-2099-0002" })).toContainText("Awaiting analyst review");
    const lodash = table.getByRole("row").filter({ hasText: CVE }).filter({ hasText: "p2b-lodash 4.17.20" });
    await expect(lodash).toContainText("Conflict");
    await expect(lodash).toContainText("Confirmed");                                // the Phase 2A match is unchanged
    await lodash.getByText("p2b-lodash 4.17.20").click();
    const panel = p.getByRole("dialog", { name: `${CVE} · p2b-lodash 4.17.20` });
    await expect(panel.getByTestId("vex-explanation")).toContainText("exploitability");
    await expect(panel).toContainText("Third Party Security");
    await expect(panel).toContainText("Publishers disagree about this component.");
    await panel.getByLabel("Status").selectOption("not_affected");
    await panel.getByLabel("Justification").selectOption("vulnerable_code_not_in_execute_path");
    await panel.getByLabel("Comment").fill("Checked in code review: merge() never receives user input");
    await panel.getByLabel("Evidence").fill("https://example.com/review/p2b-1");
    await panel.getByRole("button", { name: "Record decision" }).click();
    await expect(panel).toContainText("Analyst decision v1");

    const api = await apiAs("analyst");
    const rec = await (await api.get(`${V}/reconciliation?project_id=${SEED.project_a}&q=${CVE}`)).json();
    const pair = rec.items.find((x: { identity_key: string }) => x.identity_key === SEED.lodash_key);
    expect(pair).toMatchObject({ conflict: true, effective_status: "not_affected", effective_source: "analyst", match_class: "confirmed" });
    const hist = await (await api.get(`${V}/decisions/${pair.decision.id}/history?project_id=${SEED.project_a}`)).json();
    expect(hist.events.map((e: { version: number; action: string }) => [e.version, e.action])).toEqual([[1, "created"]]);
    // A stale version is refused by the server (optimistic concurrency).
    const stale = await api.patch(`${V}/decisions/${pair.decision.id}?project_id=${SEED.project_a}`, { data: { status: "fixed", expected_version: 7 } });
    expect(stale.status()).toBe(409);
    await api.dispose();
    await noXss(p);
    expect(functionalErrors(s)).toEqual([]);
    expectOnlyBackend(s.traffic);
    await s.close();
  });

  test("viewers read but cannot change; other projects and organisations see nothing", async ({ browser }) => {
    const s = await signInTo(browser, "viewer", "#/sbom-vex?tab=review");
    const p = s.page;
    await expect(p.getByRole("table", { name: "Vulnerability and component review" })).toBeVisible();
    await expect(p.getByRole("button", { name: "Upload VEX" })).toHaveCount(0);
    await p.getByRole("table", { name: "Vulnerability and component review" }).getByText("p2b-lodash 4.17.20").first().click();
    await expect(p.getByRole("dialog", { name: `${CVE} · p2b-lodash 4.17.20` })).toContainText("Only admins and analysts record decisions.");
    expect(s.traffic.requests.filter((r) => r.method !== "GET" && new URL(r.url).pathname.startsWith(V))).toEqual([]);

    const viewer = await apiAs("viewer");
    expect((await viewer.post(`${V}/decisions?project_id=${SEED.project_a}`, { data: { canonical_id: "CVE-2099-0002", identity_key: SEED.leftpad_key, status: "affected" } })).status()).toBe(403);
    expect((await viewer.post(`${V}/documents?project_id=${SEED.project_a}`, { data: OPENVEX, headers: { "content-type": "application/json" } })).status()).toBe(403);
    await viewer.dispose();
    for (const who of ["outsider", "admin_b"]) {
      const other = await apiAs(who as "outsider" | "admin_b");
      for (const path of ["/overview", "/documents", "/reconciliation", `/components/${SEED.lodash_key}`]) {
        expect((await other.get(`${V}${path}?project_id=${SEED.project_a}`)).status(), `${who} ${path}`).toBe(404);
      }
      await other.dispose();
    }
    // Org B holds the same p2b-lodash version: Org A's statements never apply there.
    const b = await apiAs("admin_b");
    const overview = await (await b.get(`${V}/overview?project_id=${SEED.project_c}`)).json();
    expect(overview.documents.total).toBe(0);                                      // no documents in Org B
    expect(overview.recent_documents).toEqual([]);
    const comp = await (await b.get(`${V}/components/${SEED.lodash_key}?project_id=${SEED.project_c}`)).json();
    expect(comp.statements).toEqual([]);
    await b.dispose();
    await noXss(p);
    expect(functionalErrors(s)).toEqual([]);
    expectOnlyBackend(s.traffic);
    await s.close();
  });

  test("the vulnerability detail shows VEX and catalogue intelligence, including conflicting source data", async ({ browser }) => {
    const s = await signInTo(browser, "admin", `#/sbom-vulnerabilities/${CVE}`);
    const card = s.page.getByTestId("vex-vulnerability-card");
    await expect(card).toContainText("p2b-lodash 4.17.20");
    await expect(card).toContainText("Analyst decision");
    await expect(card).toContainText("GHSA-2345-6789-cfgh");
    await expect(card).toContainText("Sources disagree on whether this record is active, withdrawn or rejected.");
    await card.getByRole("button", { name: "Review in VEX" }).click();
    await expect(s.page.getByRole("tab", { name: "Review", exact: true })).toHaveAttribute("aria-selected", "true");
    await noXss(s.page);
    expect(functionalErrors(s)).toEqual([]);
    expectOnlyBackend(s.traffic);
    await s.close();
  });
});
