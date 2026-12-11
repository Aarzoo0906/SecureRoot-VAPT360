/**
 * Component Inventory, component detail, Dependencies and Dependents against the
 * REAL backend (checkpoint 5D), FEATURE_SBOM_ENABLED=true. No route is mocked:
 * every response comes from the isolated FastAPI process and its disposable
 * database. Two tests DELAY or ABORT one request in the browser (fault
 * injection) to observe the loading and retry states; the data is still real.
 *
 * The dataset is uploaded here, through the real API, as the analyst of the
 * seeded "inventory" project:
 *   app-one  (asset inv1): root, 60 libraries (every 5th a framework) and
 *            cp5d-core-lib; app-one depends on all of them plus 2 unresolved
 *            references; every library depends on core-lib.
 *   app-two  (asset inv2): lib-000 at 2.0.0 (another version), lib-001 and
 *            core-lib again, plus 1 unresolved reference.
 *   multi    (no asset):   cp5d-multi-occ 55 times (55 occurrences).
 *
 * Seed file (CP4B_CREDENTIALS) needs: users admin, analyst, viewer, outsider
 * (Org A, member of project_b only), admin_b (Org B); project_inv,
 * project_inv_name, project_b, project_c, project_empty(_name), asset_inv1/2.
 */
import { expect, request as pwRequest, test, type APIRequestContext, type Browser, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { API, apiAs, APP, expectOnlyBackend, go, type Traffic } from "./support";

interface InvSeed {
  users: Record<string, { email: string; password: string; id: string }>;
  project_inv: string; project_inv_name: string; project_b: string; project_b_name: string; project_c: string;
  project_empty: string; project_empty_name: string; asset_inv1: string; asset_inv1_name: string; asset_inv2: string; asset_inv2_name: string;
}
const SEED: InvSeed = JSON.parse(readFileSync(process.env.CP4B_CREDENTIALS as string, "utf8"));
const SBOM = "/api/v1/sbom";
const N_LIBS = 60;
const lib = (i: number) => `cp5d-lib-${String(i).padStart(3, "0")}`;

// ---------------------------------------------------------------- dataset (CycloneDX 1.6 JSON)

const cdx = (serial: string, root: string, components: object[], dependencies: object[]) => Buffer.from(JSON.stringify({
  bomFormat: "CycloneDX", specVersion: "1.6", serialNumber: `urn:uuid:5d5d5d5d-0000-4000-8000-${serial}`, version: 1,
  metadata: { component: { type: "application", "bom-ref": root, name: root, version: "1.0.0", purl: `pkg:npm/${root}@1.0.0` } },
  components, dependencies,
}));
const CORE = { type: "library", "bom-ref": "core", name: "cp5d-core-lib", version: "3.0.0", purl: "pkg:npm/cp5d-core-lib@3.0.0",
               description: "Shared core helpers for the CP5D dataset.", supplier: { name: "CP5D Supplier Ltd" },
               licenses: [{ license: { id: "MIT" } }, { license: { id: "Apache-2.0" } }],
               hashes: [{ alg: "SHA-256", content: "ab".repeat(32) }] };
const libComponent = (i: number, version = "1.0.0") => ({
  type: i % 5 === 0 ? "framework" : "library", "bom-ref": `${lib(i)}@${version}`, name: lib(i), version, purl: `pkg:npm/${lib(i)}@${version}`,
  licenses: [{ license: { id: "MIT" } }],
});
const APP_ONE = cdx("000000000001", "cp5d-app-one", [CORE, ...Array.from({ length: N_LIBS }, (_, i) => libComponent(i))], [
  { ref: "cp5d-app-one", dependsOn: ["core", ...Array.from({ length: N_LIBS }, (_, i) => `${lib(i)}@1.0.0`), "ghost-a", "ghost-b"] },
  ...Array.from({ length: N_LIBS }, (_, i) => ({ ref: `${lib(i)}@1.0.0`, dependsOn: ["core"] })),
]);
const APP_TWO = cdx("000000000002", "cp5d-app-two", [CORE, libComponent(0, "2.0.0"), libComponent(1)], [
  { ref: "cp5d-app-two", dependsOn: ["core", `${lib(0)}@2.0.0`, `${lib(1)}@1.0.0`, "ghost-c"] },
]);
const MULTI = cdx("000000000003", "cp5d-multi", Array.from({ length: 55 }, (_, i) => ({
  type: "library", "bom-ref": `m${i}`, name: "cp5d-multi-occ", version: "1.0.0", purl: "pkg:npm/cp5d-multi-occ@1.0.0" })), []);
const INVENTORY_TOTAL = 3 + 1 + N_LIBS + 1 + 1;     // 3 roots, core, 60 libs, lib-000@2.0.0, multi-occ

// ---------------------------------------------------------------- helpers

const keys: Record<string, string> = {};               // "name@version" -> identity_key, read back from the real API

async function signInTo(browser: Browser, who: string, hash: string, project: string, viewport = { width: 1400, height: 900 }) {
  const context = await browser.newContext({ viewport, acceptDownloads: true });
  const page = await context.newPage();
  // Only the first load selects the project: a later reload keeps whatever the UI selected.
  await page.addInitScript((id) => {
    try { if (!window.sessionStorage.getItem("cp5d.seeded")) { window.localStorage.setItem("vapt360.project_id", id); window.sessionStorage.setItem("cp5d.seeded", "1"); } }
    catch { /* storage blocked */ }
  }, project);
  const traffic: Traffic = { requests: [], responses: [] };
  page.on("request", (r) => { if (!r.url().startsWith(APP)) traffic.requests.push({ method: r.method(), url: r.url() }); });
  page.on("response", (r) => { if (!r.url().startsWith(APP)) traffic.responses.push({ method: r.request().method(), url: r.url(), status: r.status() }); });
  await page.goto(`/${hash}`);
  await page.getByLabel(/e-?mail/i).fill(SEED.users[who].email);
  await page.locator("#login-password").fill(SEED.users[who].password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("navigation").first()).toBeVisible({ timeout: 30_000 });
  return { context, page, traffic };
}

const table = (p: Page) => p.getByRole("table", { name: "Project component inventory" });
const heading = (p: Page, name: string) => p.getByRole("heading", { level: 2, name, exact: true });
const hashQuery = (p: Page) => new URLSearchParams(new URL(p.url()).hash.split("?")[1] ?? "");
const inventoryCalls = (t: Traffic) => t.requests.filter((r) => new URL(r.url).pathname === `${SBOM}/components`).map((r) => new URL(r.url).searchParams);
const noOverflow = async (p: Page) => expect(await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);

async function total(api: APIRequestContext, params: Record<string, string>) {
  const res = await api.get(`${SBOM}/components?${new URLSearchParams({ project_id: SEED.project_inv, ...params })}`);
  expect(res.status()).toBe(200);
  return (await res.json()).total as number;
}

async function switchProject(p: Page, from: string, to: string) {
  await p.getByRole("button", { name: new RegExp(from) }).click();
  const dialog = p.getByRole("dialog", { name: "Choose a project" });
  await dialog.getByLabel("Client").selectOption({ label: "CP5D Client A" });
  await dialog.getByRole("button", { name: new RegExp(to) }).click();
  await expect(dialog).toHaveCount(0);
}

// ================================================================ dataset through the real API

test.describe.serial("Component Inventory against the real backend", () => {
  let analyst: APIRequestContext;
  const docIds: Record<string, string> = {};

  test.beforeAll(async () => { analyst = await apiAs("analyst" as never); });
  test.afterAll(async () => { await analyst?.dispose(); });

  test("dataset: three SBOMs uploaded by the analyst through the real API", async () => {
    const existing = await (await analyst.get(`${SBOM}/documents?project_id=${SEED.project_inv}&limit=200`)).json();
    for (const [name, body, asset] of [["app-one", APP_ONE, SEED.asset_inv1], ["app-two", APP_TWO, SEED.asset_inv2], ["multi", MULTI, null]] as const) {
      const found = existing.items.find((d: { file_name: string; import_status: string }) => d.file_name === `cp5d-${name}.cdx.json` && d.import_status === "completed");
      if (found) { docIds[name] = found.id; continue; }                                   // a rerun reuses the uploaded dataset
      const qs = new URLSearchParams({ project_id: SEED.project_inv, file_name: `cp5d-${name}.cdx.json`, ...(asset ? { asset_id: asset } : {}) });
      const res = await analyst.post(`${SBOM}/documents?${qs}`, { headers: { "Content-Type": "application/json" }, data: body });
      expect(res.status(), `${name}: ${await res.text()}`).toBe(201);
      const doc = await res.json();
      expect(doc).toMatchObject({ import_status: "completed", original_format: "cyclonedx", specification_version: "1.6" });
      docIds[name] = doc.id;
    }
    let offset = 0;
    for (;;) {
      const page = await (await analyst.get(`${SBOM}/components?project_id=${SEED.project_inv}&limit=200&offset=${offset}`)).json();
      for (const i of page.items) keys[`${i.name}@${i.version}`] = i.identity_key;
      offset += 200;
      if (offset >= page.total) { expect(page.total).toBe(INVENTORY_TOTAL); break; }
    }
    expect(keys["cp5d-core-lib@3.0.0"]).toMatch(/^[0-9a-f]{64}$/);
  });

  // ------------------------------------------------------------ inventory

  test("inventory: navigation, listing and server pagination", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "analyst", "#/sbom-overview", SEED.project_inv);
    await p.getByRole("navigation").first().getByText("Component Inventory").click();
    await expect(p).toHaveURL(/#\/sbom-inventory$/);
    await expect(table(p).getByRole("row")).toHaveCount(51);
    await expect(p.getByText(`Showing 1–50 of ${INVENTORY_TOTAL} components`)).toBeVisible();
    await expect(table(p)).toContainText("pkg:npm/cp5d-core-lib@3.0.0");
    await p.getByRole("button", { name: "Next page" }).click();
    await expect(p.getByText(`Showing 51–${INVENTORY_TOTAL} of ${INVENTORY_TOTAL} components`)).toBeVisible();
    expect(hashQuery(p).get("offset")).toBe("50");
    expect(inventoryCalls(traffic).every((q) => q.get("project_id") === SEED.project_inv && Number(q.get("limit")) <= 200)).toBe(true);
    expectOnlyBackend(traffic);
    await context.close();
  });

  test("inventory: search, type, asset and document filters, combined filters, sorting, URL persistence, Clear filters", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "analyst", "#/sbom-inventory", SEED.project_inv);
    await expect(table(p)).toBeVisible();
    // search (debounced, matched literally)
    await p.getByRole("searchbox", { name: "Search" }).fill("cp5d-lib-00");
    await expect.poll(() => hashQuery(p).get("q")).toBe("cp5d-lib-00");
    const searchTotal = await total(analyst, { q: "cp5d-lib-00" });
    expect(searchTotal).toBe(11);                                                        // lib-000..009 + lib-000@2.0.0
    await expect(table(p).getByRole("row")).toHaveCount(searchTotal + 1);
    // type
    await p.getByLabel("Component type").selectOption("framework");
    await expect.poll(() => hashQuery(p).get("type")).toBe("framework");
    const typed = await total(analyst, { q: "cp5d-lib-00", component_type: "framework" });
    await expect(table(p).getByRole("row")).toHaveCount(typed + 1);
    await p.getByRole("button", { name: "Clear filters" }).last().click();
    await expect.poll(() => hashQuery(p).toString()).toBe("");
    // asset
    await p.getByLabel("Asset", { exact: true }).selectOption(SEED.asset_inv2);
    await expect.poll(() => hashQuery(p).get("asset")).toBe(SEED.asset_inv2);
    const byAsset = await total(analyst, { asset_id: SEED.asset_inv2 });                 // the app-two document only
    await expect(p.getByText(`Showing 1–${byAsset} of ${byAsset} components`)).toBeVisible();
    await expect(table(p).getByRole("row")).toHaveCount(byAsset + 1);
    // document, combined with the asset (app-one is on another asset: no match)
    await p.getByLabel("SBOM document").selectOption(docIds["app-one"]);
    await expect.poll(() => hashQuery(p).get("document")).toBe(docIds["app-one"]);
    // Filters combine per component: one occurrence may match the asset (app-two) and another the document (app-one).
    // Only the two components present in BOTH SBOMs qualify.
    expect(await total(analyst, { asset_id: SEED.asset_inv2, document_id: docIds["app-one"] })).toBe(2);
    await expect(table(p).getByRole("row")).toHaveCount(3);
    await expect(table(p)).toContainText("cp5d-core-lib");
    await expect(table(p)).toContainText(lib(1));
    // a combination with no match
    await p.getByLabel("Component type").selectOption("framework");
    await expect(p.getByText("No matching components")).toBeVisible();
    await p.getByRole("main").getByRole("button", { name: "Clear filters" }).last().click();
    await expect.poll(() => hashQuery(p).toString()).toBe("");
    await p.getByLabel("SBOM document").selectOption(docIds["app-two"]);
    await p.getByLabel("Component type").selectOption("library");
    await expect.poll(() => hashQuery(p).get("type")).toBe("library");
    const combined = await total(analyst, { document_id: docIds["app-two"], component_type: "library" });
    await expect(table(p).getByRole("row")).toHaveCount(combined + 1);
    // sorting by occurrences: multi-occ (55) first
    await p.getByRole("button", { name: "Clear filters" }).last().click();
    await p.getByLabel("Sort by").selectOption("occurrences");
    await expect(p.getByLabel("Order", { exact: true })).toHaveValue("desc");
    await expect(table(p).getByRole("row").nth(1)).toContainText("cp5d-multi-occ");
    // URL persistence: a reload restores the same view and request
    await p.getByRole("searchbox", { name: "Search" }).fill("core");
    await expect.poll(() => hashQuery(p).get("q")).toBe("core");
    const before = new URL(p.url()).hash;
    await p.reload();
    await expect(table(p).getByRole("row").nth(1)).toContainText("cp5d-core-lib");
    expect(new URL(p.url()).hash).toBe(before);
    await expect(p.getByRole("searchbox", { name: "Search" })).toHaveValue("core");
    await expect(p.getByLabel("Sort by")).toHaveValue("occurrences");
    const last = inventoryCalls(traffic).at(-1)!;
    expect(Object.fromEntries(last)).toMatchObject({ project_id: SEED.project_inv, q: "core", sort: "occurrences" });
    expectOnlyBackend(traffic);
    await context.close();
  });

  test("inventory: project switching, empty project, and back", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "admin", "#/sbom-inventory", SEED.project_inv);
    await expect(p.getByText(`of ${INVENTORY_TOTAL} components`)).toBeVisible();
    await switchProject(p, SEED.project_inv_name, SEED.project_empty_name);
    await expect(p.getByText("No components yet")).toBeVisible();
    expect(inventoryCalls(traffic).at(-1)!.get("project_id")).toBe(SEED.project_empty);
    await switchProject(p, SEED.project_empty_name, SEED.project_inv_name);
    await expect(p.getByText(`of ${INVENTORY_TOTAL} components`)).toBeVisible();
    expectOnlyBackend(traffic);
    await context.close();
  });

  // ------------------------------------------------------------ component detail

  test("detail: overview metadata, licences, checksums, other versions", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "analyst", "#/sbom-inventory?q=core", SEED.project_inv);
    await table(p).getByRole("row", { name: /cp5d-core-lib/ }).click();
    await expect(heading(p, "cp5d-core-lib")).toBeVisible();
    expect(new URL(p.url()).hash).toBe(`#/sbom-inventory/${keys["cp5d-core-lib@3.0.0"]}?q=core`);
    await expect(p.getByText("3.0.0 · Library · 2 documents · 2 occurrences")).toBeVisible();
    await expect(p.getByTestId("component-purl")).toHaveText("pkg:npm/cp5d-core-lib@3.0.0");
    await expect(p.getByText("Shared core helpers for the CP5D dataset.")).toBeVisible();
    await expect(p.getByText("CP5D Supplier Ltd")).toBeVisible();
    await expect(p.getByRole("list", { name: "Licences" })).toContainText("MIT");
    await expect(p.getByRole("list", { name: "Licences" })).toContainText("Apache-2.0");
    await expect(p.getByRole("list", { name: "Checksums" })).toContainText("ab".repeat(32));
    // other versions: lib-000 1.0.0 <-> 2.0.0
    await go(p, `#/sbom-inventory/${keys[`${lib(0)}@1.0.0`]}`);
    await expect(heading(p, lib(0))).toBeVisible();
    const versions = p.getByRole("table", { name: "Other versions" });
    await versions.getByRole("row", { name: /2\.0\.0/ }).click();
    await expect(p.getByText(/^2\.0\.0 · /)).toBeVisible();
    expect(new URL(p.url()).hash).toBe(`#/sbom-inventory/${keys[`${lib(0)}@2.0.0`]}`);
    await p.goBack();
    await expect(p.getByText(/^1\.0\.0 · /)).toBeVisible();
    expectOnlyBackend(traffic);
    await context.close();
  });

  test("detail: occurrences, occurrence pagination, SBOM document navigation and back", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "analyst", `#/sbom-inventory/${keys["cp5d-multi-occ@1.0.0"]}/occurrences`, SEED.project_inv);
    const occ = p.getByRole("table", { name: "Component occurrences" });
    await expect(occ.getByRole("row")).toHaveCount(51);
    await expect(p.getByText("Showing 1–50 of 55 occurrences")).toBeVisible();
    await p.getByRole("button", { name: "Next page" }).click();
    await expect(p.getByText("Showing 51–55 of 55 occurrences")).toBeVisible();
    await go(p, `#/sbom-inventory/${keys["cp5d-core-lib@3.0.0"]}/occurrences`);
    await expect(occ.getByRole("row")).toHaveCount(3);
    await expect(occ).toContainText(SEED.asset_inv1_name);
    await occ.getByRole("button", { name: /Open SBOM document cp5d-app-one/ }).click();
    await expect(p).toHaveURL(new RegExp(`#/sbom-documents/${docIds["app-one"]}/components$`));
    await expect(p.getByRole("tablist", { name: "SBOM document sections" })).toBeVisible();
    await p.goBack();
    await expect(heading(p, "cp5d-core-lib")).toBeVisible();
    await expect(p.getByRole("tab", { name: /Occurrences/ })).toHaveAttribute("aria-selected", "true");
    expectOnlyBackend(traffic);
    await context.close();
  });

  // ------------------------------------------------------------ dependencies and dependents

  test("dependencies: paged, relationship types, resolved and unresolved, related-component navigation and back", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "analyst", `#/sbom-inventory/${keys["cp5d-app-one@1.0.0"]}/dependencies?q=app`, SEED.project_inv);
    const t = p.getByRole("table", { name: "Component dependencies" });
    await expect(t.getByRole("row")).toHaveCount(51);
    await expect(p.getByText(`Showing 1–50 of ${N_LIBS + 3} dependencies`)).toBeVisible();
    await expect(t.getByRole("row", { name: /cp5d-core-lib/ })).toContainText("depends on");
    await expect(t.getByRole("row", { name: /cp5d-core-lib/ })).toContainText("Resolved");
    await p.getByRole("button", { name: "Next page" }).click();
    await expect(p.getByText(`Showing 51–${N_LIBS + 3} of ${N_LIBS + 3} dependencies`)).toBeVisible();
    const relationships = traffic.requests.filter((r) => new URL(r.url).pathname.endsWith("/relationships")).map((r) => new URL(r.url).searchParams);
    expect(Object.fromEntries(relationships.at(-1)!)).toEqual({ project_id: SEED.project_inv, direction: "dependencies", limit: "50", offset: "50" });
    // unresolved references: raw text, flagged, no link
    const ghosts = t.getByTestId("unresolved-reference");
    await expect(ghosts).toHaveText(["ghost-a", "ghost-b"]);
    for (const g of ["ghost-a", "ghost-b"]) {
      const row = t.getByRole("row", { name: new RegExp(g) });
      await expect(row).toContainText("Unresolved reference");
      await expect(row.getByRole("button")).toHaveCount(0);
    }
    // open a resolved related component, then the browser's back button
    await t.getByRole("button", { name: `Open component ${lib(59)} 1.0.0` }).click();
    await expect(heading(p, lib(59))).toBeVisible();
    expect(new URL(p.url()).hash).toBe(`#/sbom-inventory/${keys[`${lib(59)}@1.0.0`]}?q=app`);
    await p.getByRole("tab", { name: "Dependencies" }).click();
    await expect(p.getByRole("table", { name: "Component dependencies" }).getByRole("row")).toHaveCount(2);   // core-lib only
    await p.goBack();                                                                   // tab changes replace the entry: one step back
    await expect(heading(p, "cp5d-app-one")).toBeVisible();
    await expect(p.getByRole("tab", { name: "Dependencies" })).toHaveAttribute("aria-selected", "true");
    expectOnlyBackend(traffic);
    await context.close();
  });

  test("dependents: paged, resolved rows open their component; an empty list says so", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "viewer", `#/sbom-inventory/${keys["cp5d-core-lib@3.0.0"]}/dependents`, SEED.project_inv);
    const t = p.getByRole("table", { name: "Component dependents" });
    await expect(p.getByText(`Showing 1–50 of ${N_LIBS + 2} dependents`)).toBeVisible();      // 60 libraries + 2 roots
    await p.getByRole("button", { name: "Next page" }).click();
    await expect(p.getByText(`Showing 51–${N_LIBS + 2} of ${N_LIBS + 2} dependents`)).toBeVisible();
    await p.getByRole("button", { name: "Previous page" }).click();
    await expect(p.getByText(`Showing 1–50 of ${N_LIBS + 2} dependents`)).toBeVisible();
    await t.getByRole("button", { name: /^Open component cp5d-app-two/ }).click();
    await expect(heading(p, "cp5d-app-two")).toBeVisible();
    await p.getByRole("tab", { name: "Dependents" }).click();
    await expect(p.getByText("No dependents", { exact: true })).toBeVisible();
    // the viewer only read
    expect(traffic.requests.filter((r) => r.method !== "GET" && !new URL(r.url).pathname.startsWith("/api/v1/auth/"))).toEqual([]);
    expectOnlyBackend(traffic);
    await context.close();
  });

  // ------------------------------------------------------------ security

  test("security: unauthenticated requests are refused", async () => {
    const anon = await pwRequest.newContext({ baseURL: API });
    const key = keys["cp5d-core-lib@3.0.0"];
    for (const path of [`${SBOM}/components?project_id=${SEED.project_inv}`, `${SBOM}/components/${key}?project_id=${SEED.project_inv}`,
                        `${SBOM}/components/${key}/relationships?project_id=${SEED.project_inv}`]) {
      const res = await anon.get(path);
      expect(res.status(), path).toBe(401);
      expect(await res.text()).not.toContain("cp5d-core-lib");
    }
    await anon.dispose();
  });

  test("security: same-organisation cross-project isolation (explicit)", async ({ browser }) => {
    // outsider: Org A analyst, member of project_b only. The component exists in project_inv, not in project_b.
    const outsider = await apiAs("outsider" as never);
    const key = keys["cp5d-core-lib@3.0.0"];
    const own = await outsider.get(`${SBOM}/components?project_id=${SEED.project_b}`);
    expect(own.status()).toBe(200);                                                     // positive control: the token works
    expect((await own.json()).total).toBe(0);
    for (const project of [SEED.project_b, SEED.project_inv]) {
      for (const path of [`${SBOM}/components/${key}?project_id=${project}`,
                          `${SBOM}/components/${key}?project_id=${project}&limit=1&offset=0`,
                          `${SBOM}/components/${key}/relationships?project_id=${project}&direction=dependencies`,
                          `${SBOM}/components/${key}/relationships?project_id=${project}&direction=dependents`]) {
        const res = await outsider.get(path);
        const body = await res.text();
        expect(res.status(), path).toBe(404);
        for (const leak of ["cp5d-core-lib", "CP5D Supplier", "occurrences", "related_", "cp5d-app-one", "MIT", key]) expect(body, `${path} leaks ${leak}`).not.toContain(leak);
      }
    }
    await outsider.dispose();
    // the same through the UI, with project_b selected
    const { context, page: p, traffic } = await signInTo(browser, "outsider", `#/sbom-inventory/${key}/dependencies`, SEED.project_b);
    await expect(p.getByText("Component not found")).toBeVisible();
    await expect(p.getByText("cp5d-core-lib")).toHaveCount(0);
    expect(traffic.responses.filter((r) => new URL(r.url).pathname.includes(key)).every((r) => r.status === 404)).toBe(true);
    expect(traffic.requests.filter((r) => new URL(r.url).pathname.endsWith("/relationships"))).toEqual([]);   // never asked for relationships
    await context.close();
  });

  test("security: cross-organisation isolation and invalid identifiers", async ({ browser }) => {
    const other = await apiAs("admin_b" as never);
    const key = keys["cp5d-core-lib@3.0.0"];
    for (const project of [SEED.project_c, SEED.project_inv]) {
      for (const path of [`${SBOM}/components?project_id=${project}`, `${SBOM}/components/${key}?project_id=${project}`,
                          `${SBOM}/components/${key}/relationships?project_id=${project}`]) {
        const res = await other.get(path);
        if (project === SEED.project_c && path.endsWith(`components?project_id=${project}`)) {
          expect(res.status()).toBe(200);                                               // own (empty) project: positive control
          expect((await res.json()).total).toBe(0);
        } else {
          expect(res.status(), path).toBe(404);
          expect(await res.text()).not.toContain("cp5d-core-lib");
        }
      }
    }
    await other.dispose();
    const analyst2 = await apiAs("analyst" as never);
    for (const bad of [key.toUpperCase(), key.slice(1), `${key}0`, "not-a-key"]) {
      expect((await analyst2.get(`${SBOM}/components/${bad}?project_id=${SEED.project_inv}`)).status(), bad).toBe(422);
    }
    await analyst2.dispose();
    const { context, page: p, traffic } = await signInTo(browser, "analyst", `#/sbom-inventory/${key.toUpperCase()}/dependencies`, SEED.project_inv);
    await expect(p.getByText("Invalid component link")).toBeVisible();
    expect(traffic.requests.filter((r) => new URL(r.url).pathname.startsWith(`${SBOM}/components/`))).toEqual([]);
    await context.close();
  });

  test("security: viewer reads the inventory and detail with GET only and cannot upload", async ({ browser }) => {
    const { context, page: p, traffic } = await signInTo(browser, "viewer", "#/sbom-inventory", SEED.project_inv);
    await expect(p.getByText(`of ${INVENTORY_TOTAL} components`)).toBeVisible();
    await table(p).getByRole("row", { name: /cp5d-core-lib/ }).click();
    await expect(heading(p, "cp5d-core-lib")).toBeVisible();
    await go(p, "#/sbom-documents");
    await expect(p.getByRole("table", { name: "SBOM documents" })).toBeVisible();
    await expect(p.getByRole("button", { name: "Upload SBOM" })).toHaveCount(0);
    expect(traffic.requests.filter((r) => r.method !== "GET" && !new URL(r.url).pathname.startsWith("/api/v1/auth/"))).toEqual([]);
    const viewer = await apiAs("viewer" as never);
    const up = await viewer.post(`${SBOM}/documents?project_id=${SEED.project_inv}`, { headers: { "Content-Type": "application/json" }, data: MULTI });
    expect(up.status()).toBe(403);
    await viewer.dispose();
    await context.close();
  });

  // ------------------------------------------------------------ UI states

  test("UI: loading state (delayed real response) and an error with Retry (one aborted request)", async ({ browser }) => {
    const key = keys["cp5d-core-lib@3.0.0"];
    const { context, page: p } = await signInTo(browser, "analyst", "#/sbom-inventory", SEED.project_inv);
    await expect(table(p)).toBeVisible();
    // fault injection: delay the next detail response (still the real one). In development the page may issue the
    // request twice and cancel the superseded one while it is held here; continuing a request the page already
    // cancelled throws "Route is already handled" (2026-12-07 re-run). Only that case is tolerated; the assertions
    // below still require the loading state and the real response.
    await p.route((u) => u.origin === API && u.pathname === `${SBOM}/components/${key}`, async (route) => {
      await new Promise((r) => setTimeout(r, 1500));
      await route.continue().catch((e: unknown) => { if (!/already handled/i.test(String(e))) throw e; });
    }, { times: 2 });
    await go(p, `#/sbom-inventory/${key}`);
    await expect(p.getByText("Loading component…")).toBeVisible();
    await expect(heading(p, "cp5d-core-lib")).toBeVisible({ timeout: 15_000 });
    // fault injection: the relationships request fails at the network level until Retry
    let failing = true;
    await p.route((u) => u.origin === API && u.pathname === `${SBOM}/components/${key}/relationships`, (route) => (failing ? route.abort("failed") : route.continue()));
    await p.getByRole("tab", { name: "Dependents" }).click();
    await expect(p.getByText("Dependents unavailable")).toBeVisible();
    await expect(p.getByText("The dependents of this component could not be loaded. Try again in a moment.")).toBeVisible();
    failing = false;
    await p.getByRole("button", { name: "Retry" }).click();
    await expect(p.getByText(`Showing 1–50 of ${N_LIBS + 2} dependents`)).toBeVisible();
    await context.close();
  });

  test("UI: empty states and a stale filter", async ({ browser }) => {
    const { context, page: p } = await signInTo(browser, "admin", `#/sbom-inventory?document=${docIds["app-one"]}`, SEED.project_empty);
    // a document id of another project in the URL: the real 404 is handled, the filter is dropped
    await expect(p.getByText("No components yet").or(p.getByText(/no longer available|not found/i)).first()).toBeVisible();
    await go(p, `#/sbom-inventory/${keys["cp5d-multi-occ@1.0.0"]}/dependencies`);
    await expect(p.getByText("Component not found")).toBeVisible();                       // not in the empty project
    await context.close();
    const second = await signInTo(browser, "analyst", `#/sbom-inventory/${keys["cp5d-multi-occ@1.0.0"]}/dependencies`, SEED.project_inv);
    await expect(second.page.getByText("No dependencies", { exact: true })).toBeVisible();
    await second.context.close();
  });

  test("UI: phone width keeps the essentials without horizontal scrolling", async ({ browser }) => {
    const { context, page: p } = await signInTo(browser, "analyst", "#/sbom-inventory", SEED.project_inv, { width: 390, height: 844 });
    await expect(table(p)).toBeVisible();
    await noOverflow(p);
    await go(p, `#/sbom-inventory/${keys["cp5d-app-one@1.0.0"]}/dependencies`);
    const t = p.getByRole("table", { name: "Component dependencies" });
    await expect(t).toBeVisible();
    for (const shown of ["Related component", "Relationship", "Resolution"]) await expect(t.getByRole("columnheader", { name: shown })).toBeVisible();
    await noOverflow(p);
    await go(p, `#/sbom-inventory/${keys["cp5d-multi-occ@1.0.0"]}/occurrences`);
    await expect(p.getByRole("table", { name: "Component occurrences" })).toBeVisible();
    await noOverflow(p);
    await context.close();
  });
});
