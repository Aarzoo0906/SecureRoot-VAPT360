/**
 * SBOM module against the REAL backend with FEATURE_SBOM_ENABLED=true
 * (checkpoint 4B). No route is mocked; persistence is re-read through the API
 * and, separately, checked in the database by the operator's verify step.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { expect, test, type APIRequestContext, type BrowserContext, type Page } from "@playwright/test";
import { API, apiAs, expectOnlyBackend, go, SEED, sha256, signIn, type Traffic } from "./support";

const SBOM = "/api/v1/sbom/documents";
const SENTINEL = "CP4B-AUDIT-SENTINEL-7f3a";
const MIB = 1024 * 1024;

// ---------------------------------------------------------------- source documents

const CDX = {
  bomFormat: "CycloneDX", specVersion: "1.6", serialNumber: "urn:uuid:7c0a4c4e-4b1b-4f7e-9d0a-c4b000000001", version: 1,
  metadata: {
    timestamp: "2026-11-27T10:00:00Z",
    tools: { components: [{ type: "application", name: "cp4b-generator", version: "1.0.0" }] },
    component: { type: "application", "bom-ref": "cp4b-storefront", name: "cp4b-storefront", version: "2.4.0" },
  },
  components: [
    { type: "library", "bom-ref": "pkg:npm/lodash@4.17.21", name: "lodash", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21",
      licenses: [{ license: { id: "MIT" } }], description: SENTINEL,
      externalReferences: [{ type: "website", url: `https://secret.cp4b.example.com/path?token=${SENTINEL}` }] },
    { type: "library", "bom-ref": "pkg:npm/express@4.19.2", name: "express", version: "4.19.2", purl: "pkg:npm/express@4.19.2",
      licenses: [{ license: { id: "MIT" } }] },
  ],
  dependencies: [
    { ref: "cp4b-storefront", dependsOn: ["pkg:npm/lodash@4.17.21", "pkg:npm/express@4.19.2"] },
    { ref: "pkg:npm/express@4.19.2", dependsOn: [] },
  ],
};
const CDX_BYTES = Buffer.from(JSON.stringify(CDX, null, 2));
const CDX_NAME = "cp4b-storefront.cdx.json";
const EXPECTED_COMPONENTS = ["cp4b-storefront", "express", "lodash"];
const EXPECTED_DEPENDENCIES = ["cp4b-storefront->pkg:npm/express@4.19.2", "cp4b-storefront->pkg:npm/lodash@4.17.21"];

// Detected as CycloneDX 1.6, but a component has no name: recorded as a failed import.
const MALFORMED = Buffer.from(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
  components: [{ type: "library", "bom-ref": "nameless", version: "1.0.0", description: SENTINEL }] }));
const UNSUPPORTED = Buffer.from(JSON.stringify({ hello: "world", note: SENTINEL }));

const SPDX = Buffer.from(JSON.stringify({
  spdxVersion: "SPDX-2.3", dataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", name: "cp4b-analyst-sbom",
  documentNamespace: "https://cp4b.example.com/spdx/analyst-1",
  creationInfo: { created: "2026-11-27T10:00:00Z", creators: ["Tool: cp4b-test-1.0"] },
  packages: [
    { SPDXID: "SPDXRef-Package-app", name: "cp4b-analyst-app", versionInfo: "1.0.0", downloadLocation: "NOASSERTION", licenseConcluded: "MIT" },
    { SPDXID: "SPDXRef-Package-left-pad", name: "left-pad", versionInfo: "1.3.0", downloadLocation: "NOASSERTION",
      externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: "pkg:npm/left-pad@1.3.0" }] },
  ],
  relationships: [
    { spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: "SPDXRef-Package-app" },
    { spdxElementId: "SPDXRef-Package-app", relationshipType: "DEPENDS_ON", relatedSpdxElement: "SPDXRef-Package-left-pad" },
  ],
}));

// ---------------------------------------------------------------- helpers

const sbomPosts = (t: Traffic) => t.requests.filter((r) => r.method === "POST" && new URL(r.url).pathname === SBOM);

async function openUpload(p: Page) {
  await go(p, "#/sbom-documents");
  await expect(p.getByRole("table", { name: "SBOM documents" }).or(p.getByText("No SBOM documents yet"))).toBeVisible();
  await p.getByRole("button", { name: "Upload SBOM" }).first().click();
  await expect(p.getByRole("dialog", { name: "Upload SBOM" })).toBeVisible();
}

async function closeUpload(p: Page) {
  const dialog = p.getByRole("dialog", { name: "Upload SBOM" });
  const another = dialog.getByRole("button", { name: "Upload another" });
  if (await another.isVisible()) await another.click();
  await dialog.getByRole("button", { name: "Close" }).last().click();
  await expect(dialog).toHaveCount(0);
}

async function uploadThroughUi(p: Page, name: string, buffer: Buffer, assetId?: string) {
  await openUpload(p);
  await p.getByTestId("sbom-file-input").setInputFiles({ name, mimeType: "application/json", buffer });
  await expect(p.getByTestId("sbom-selected-file")).toHaveText(name);
  if (assetId) {
    await expect(p.getByLabel("Asset (optional)").locator(`option[value="${assetId}"]`)).toHaveCount(1);
    await p.getByLabel("Asset (optional)").selectOption(assetId);
  }
  const req = p.waitForRequest((r) => r.method() === "POST" && new URL(r.url()).pathname === SBOM);
  const res = p.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === SBOM);
  await p.getByRole("button", { name: "Upload and import" }).click();
  return { request: await req, response: await res };
}

async function listProjectA(api: APIRequestContext) {
  const res = await api.get(`${SBOM}?project_id=${SEED.project_a}&limit=200`);
  expect(res.status()).toBe(200);
  return (await res.json()) as { items: { id: string; document_sha256: string; import_status: string; file_name: string }[]; total: number };
}

// ---------------------------------------------------------------- Org Admin: the main flow, one signed-in context

test.describe.serial("Org Admin against the real backend", () => {
  let context: BrowserContext;
  let p: Page;
  let traffic: Traffic;
  let admin: APIRequestContext;
  let docId = "";

  test.beforeAll(async ({ browser }) => {
    ({ context, page: p, traffic } = await signIn(browser, "admin", "#/sbom-overview"));
    admin = await apiAs("admin");
  });
  test.afterAll(async () => { await context?.close(); await admin?.dispose(); });

  test("module discovery and navigation", async () => {
    const nav = p.getByRole("navigation").first();
    for (const label of ["SBOM Overview", "SBOM Documents", "SBOM Components", "SBOM Dependencies"]) await expect(nav.getByText(label)).toBeVisible();
    await expect(p.getByText("No SBOM documents yet")).toBeVisible();
    const discovery = traffic.responses.filter((r) => new URL(r.url).pathname === "/api/v1/modules");
    expect(discovery.length).toBeGreaterThanOrEqual(1);
    expect(discovery.every((r) => r.status === 200)).toBe(true);
    const lists = traffic.requests.filter((r) => new URL(r.url).pathname === SBOM);
    expect(lists.length).toBeGreaterThanOrEqual(1);
    expect(lists.every((r) => new URL(r.url).searchParams.get("project_id") === SEED.project_a)).toBe(true);
    await nav.getByText("SBOM Documents").click();
    await expect(p).toHaveURL(/#\/sbom-documents$/);
    expectOnlyBackend(traffic);
  });

  test("CycloneDX JSON upload: raw bytes, project and asset, persisted document, components and dependencies", async () => {
    const { request, response } = await uploadThroughUi(p, CDX_NAME, CDX_BYTES, SEED.asset_a);
    const q = Object.fromEntries(new URL(request.url()).searchParams);
    expect(q).toEqual({ project_id: SEED.project_a, asset_id: SEED.asset_a, file_name: CDX_NAME });
    expect(request.headers()["content-type"]).toBe("application/json");
    expect(request.headers()["content-type"]).not.toMatch(/multipart/);
    // Playwright does not expose a File/Blob fetch body, so the raw-bytes property is
    // proven server-side: the stored SHA-256 and size equal the source file's (below).
    expect(response.status()).toBe(201);
    const created = await response.json();
    docId = created.id;
    expect(created).toMatchObject({ project_id: SEED.project_a, asset_id: SEED.asset_a, file_name: CDX_NAME, import_status: "completed",
                                    original_format: "cyclonedx", serialization: "json", specification_version: "1.6",
                                    document_sha256: sha256(CDX_BYTES), file_size: CDX_BYTES.length });
    const success = p.getByTestId("sbom-upload-success");
    await expect(success).toContainText("cp4b-storefront");
    await expect(success).toContainText(`${created.component_count} components`);

    // Re-read through the API: the import persisted as the source describes it.
    const detail = await (await admin.get(`${SBOM}/${docId}`)).json();
    expect(detail).toMatchObject({ id: docId, import_status: "completed", asset_id: SEED.asset_a, document_sha256: sha256(CDX_BYTES),
                                   component_count: EXPECTED_COMPONENTS.length, dependency_count: EXPECTED_DEPENDENCIES.length });
    const comps = await (await admin.get(`${SBOM}/${docId}/components?limit=100`)).json();
    expect(comps.total).toBe(EXPECTED_COMPONENTS.length);
    expect(comps.items.map((c: { name: string }) => c.name).sort()).toEqual(EXPECTED_COMPONENTS);
    expect(comps.items.find((c: { name: string }) => c.name === "lodash").purl).toBe("pkg:npm/lodash@4.17.21");
    const deps = await (await admin.get(`${SBOM}/${docId}/dependencies?limit=100`)).json();
    expect(deps.total).toBe(EXPECTED_DEPENDENCIES.length);
    expect(deps.items.map((d: { source_reference: string; target_reference: string }) => `${d.source_reference}->${d.target_reference}`).sort())
      .toEqual(EXPECTED_DEPENDENCIES);
    expect(deps.items.every((d: { resolution_status: string }) => d.resolution_status === "resolved")).toBe(true);
    await closeUpload(p);
  });

  test("document list, detail, components and dependencies in the UI", async () => {
    await go(p, "#/sbom-documents");
    const table = p.getByRole("table", { name: "SBOM documents" });
    await expect(table.getByText("cp4b-storefront", { exact: true })).toBeVisible();
    await expect(table).toContainText("CycloneDX JSON");
    await go(p, `#/sbom-documents/${docId}`);
    await expect(p.getByRole("heading", { name: "cp4b-storefront" })).toBeVisible();
    await expect(p.getByText(sha256(CDX_BYTES))).toBeVisible();
    const main = p.getByRole("main");
    await expect(main.getByText(SEED.project_a_name)).toBeVisible();
    await expect(main.getByText(SEED.asset_a_name, { exact: true })).toBeVisible();

    await p.getByRole("tab", { name: "Components" }).click();
    const components = p.getByRole("table", { name: "SBOM components" });
    for (const name of EXPECTED_COMPONENTS) await expect(components).toContainText(name);
    await expect(components).toContainText("pkg:npm/express@4.19.2");
    await expect(components.locator("tbody tr")).toHaveCount(EXPECTED_COMPONENTS.length);

    await p.getByRole("tab", { name: "Dependencies" }).click();
    const deps = p.getByRole("table", { name: "SBOM dependency relationships" });
    await expect(deps).toContainText("pkg:npm/lodash@4.17.21");
    await expect(deps).toContainText("pkg:npm/express@4.19.2");
    await expect(deps.locator("tbody tr")).toHaveCount(EXPECTED_DEPENDENCIES.length);
  });

  test("download: identical bytes and SHA-256, filename, no-store and nosniff", async () => {
    await p.getByRole("tab", { name: "Overview" }).click();
    const response = p.waitForResponse((r) => new URL(r.url()).pathname === `${SBOM}/${docId}/download`);
    const download = p.waitForEvent("download");
    await p.getByRole("button", { name: "Download" }).first().click();
    const res = await response;
    expect(res.status()).toBe(200);
    const h = res.headers();
    expect(h["cache-control"]).toBe("no-store");
    expect(h["x-content-type-options"]).toBe("nosniff");
    expect(h["content-disposition"]).toBe(`attachment; filename="${CDX_NAME}"`);
    expect(res.request().headers()["authorization"]).toMatch(/^Bearer /);
    const file = await download;
    expect(file.suggestedFilename()).toBe(CDX_NAME);
    const bytes = readFileSync((await file.path()) as string);
    expect(bytes.equals(CDX_BYTES)).toBe(true);
    expect(sha256(bytes)).toBe(sha256(CDX_BYTES));
  });

  test("duplicate: 409, a link to the existing document, no second row", async () => {
    const { response } = await uploadThroughUi(p, CDX_NAME, CDX_BYTES, SEED.asset_a);
    expect(response.status()).toBe(409);
    expect((await response.json()).detail.existing_document_id).toBe(docId);
    await expect(p.getByTestId("sbom-upload-error")).toContainText("Already imported");
    await p.getByRole("button", { name: "Open the existing document" }).click();
    await expect(p).toHaveURL(new RegExp(`#/sbom-documents/${docId}`));
    const list = await listProjectA(admin);
    expect(list.items.filter((d) => d.document_sha256 === sha256(CDX_BYTES))).toHaveLength(1);
  });

  test("malformed but detected document: failed status, error codes, no bytes, no children", async () => {
    const { response } = await uploadThroughUi(p, "cp4b-malformed.cdx.json", MALFORMED);
    expect(response.status()).toBe(422);
    const detail = (await response.json()).detail;
    expect(detail).toMatchObject({ import_status: "failed", validation_status: "invalid", detected_format: "cyclonedx", specification_version: "1.6" });
    expect(detail.errors.length).toBeGreaterThan(0);
    const error = p.getByTestId("sbom-upload-error");
    await expect(error).toContainText("Import failed");
    await expect(error).toContainText(detail.errors[0].code);
    const stored = await (await admin.get(`${SBOM}/${detail.document_id}`)).json();
    expect(stored).toMatchObject({ import_status: "failed", component_count: 0, dependency_count: 0 });
    expect((await admin.get(`${SBOM}/${detail.document_id}/download`)).status()).toBe(404);
    expect((await (await admin.get(`${SBOM}/${detail.document_id}/components`)).json()).total).toBe(0);
    expect((await (await admin.get(`${SBOM}/${detail.document_id}/dependencies`)).json()).total).toBe(0);
    await closeUpload(p);
  });

  test("unsupported document: recorded as failed, not validated", async () => {
    const { response } = await uploadThroughUi(p, "cp4b-notes.json", UNSUPPORTED);
    expect(response.status()).toBe(422);
    const detail = (await response.json()).detail;
    expect(detail).toMatchObject({ import_status: "failed", validation_status: "not_validated", detected_format: null });
    await expect(p.getByTestId("sbom-upload-error")).toContainText("Import failed");
    await closeUpload(p);
    await go(p, "#/sbom-documents");
    await expect(p.getByRole("table", { name: "SBOM documents" })).toContainText("Unsupported");
  });

  test("oversized: the client blocks > 50 MiB; one controlled > 20 MiB request gets the backend's 413", async () => {
    const testInfo = test.info();
    await openUpload(p);
    const before = sbomPosts(traffic).length;
    const huge = testInfo.outputPath("cp4b-huge.json");
    writeFileSync(huge, Buffer.alloc(50 * MIB + 1, 32));
    await p.getByTestId("sbom-file-input").setInputFiles(huge);
    await expect(p.getByRole("alert").filter({ hasText: "SBOM uploads are limited to 50.0 MiB" })).toBeVisible();
    await expect(p.getByRole("button", { name: "Upload and import" })).toBeDisabled();
    expect(sbomPosts(traffic).length).toBe(before);                               // nothing sent

    const large = testInfo.outputPath("cp4b-large.json");
    writeFileSync(large, Buffer.alloc(20 * MIB + MIB, 32));
    await p.getByTestId("sbom-file-input").setInputFiles(large);
    await expect(p.getByText(/default 20\.0 MiB limit/)).toBeVisible();          // warning, still allowed
    const res = p.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === SBOM);
    await p.getByRole("button", { name: "Upload and import" }).click();
    expect((await res).status()).toBe(413);
    await expect(p.getByTestId("sbom-upload-error")).toContainText("Upload refused");
    expect(sbomPosts(traffic).length).toBe(before + 1);                           // exactly one controlled request
    await closeUpload(p);
  });

  test("415: a multipart form is refused and stores nothing", async () => {
    const total = (await listProjectA(admin)).total;
    const res = await admin.post(`${SBOM}?project_id=${SEED.project_a}`, {
      multipart: { file: { name: "cp4b-multipart.cdx.json", mimeType: "application/json", buffer: Buffer.from('{"bomFormat":"CycloneDX","specVersion":"1.6"}') } },
    });
    expect(res.status()).toBe(415);
    expect((await listProjectA(admin)).total).toBe(total);
    expectOnlyBackend(traffic);
  });
});

// ---------------------------------------------------------------- isolation (API, real tokens)

test.describe.serial("Same-organisation outsider and cross-organisation access", () => {
  test("outsider (Org A, not a member of Project A) and Org B admin get 404", async () => {
    const admin = await apiAs("admin");
    const docs = (await listProjectA(admin)).items;
    const completed = docs.find((d) => d.import_status === "completed");
    expect(completed).toBeTruthy();
    const id = completed!.id;
    for (const who of ["outsider", "admin_b"] as const) {
      const api = await apiAs(who);
      for (const path of [`${SBOM}?project_id=${SEED.project_a}`, `${SBOM}/${id}`, `${SBOM}/${id}/components`, `${SBOM}/${id}/dependencies`, `${SBOM}/${id}/download`]) {
        const res = await api.get(path);
        expect(res.status(), `${who} GET ${path}`).toBe(404);
        expect(await res.text()).not.toContain("cp4b-storefront");
      }
      const up = await api.post(`${SBOM}?project_id=${SEED.project_a}`, { headers: { "Content-Type": "application/json" }, data: CDX_BYTES });
      expect(up.status(), `${who} POST`).toBe(404);
      // Positive controls: the same tokens work for what the user may read.
      const own = who === "outsider" ? SEED.project_b : SEED.project_c;
      const ownList = await api.get(`${SBOM}?project_id=${own}`);
      expect(ownList.status()).toBe(200);
      expect((await ownList.json()).total).toBe(0);
      await api.dispose();
    }
    expect((await listProjectA(admin)).items.length).toBe(docs.length);                   // nothing was added
    await admin.dispose();
  });
});

// ---------------------------------------------------------------- Viewer and Analyst

test("Viewer: reads and downloads, cannot upload", async ({ browser }) => {
  const { context, page: p, traffic } = await signIn(browser, "viewer", "#/sbom-documents");
  const table = p.getByRole("table", { name: "SBOM documents" });
  await expect(table.getByText("cp4b-storefront", { exact: true })).toBeVisible();
  await expect(p.getByRole("button", { name: "Upload SBOM" })).toHaveCount(0);
  await expect(table.getByRole("button", { name: "Download" })).toHaveCount(1);          // only the completed import keeps a file
  const download = p.waitForEvent("download");
  await table.getByRole("button", { name: "Download" }).click();
  const bytes = readFileSync((await (await download).path()) as string);
  expect(sha256(bytes)).toBe(sha256(CDX_BYTES));
  expect(traffic.requests.filter((r) => r.method !== "GET" && !new URL(r.url).pathname.startsWith("/api/v1/auth/"))).toEqual([]);
  expectOnlyBackend(traffic);
  await context.close();

  const api = await apiAs("viewer");
  const up = await api.post(`${SBOM}?project_id=${SEED.project_a}`, { headers: { "Content-Type": "application/json" }, data: SPDX });
  expect(up.status()).toBe(403);
  await api.dispose();
});

test("Analyst: can upload (SPDX 2.3 JSON)", async ({ browser }) => {
  const { context, page: p, traffic } = await signIn(browser, "analyst", "#/sbom-documents");
  const { request, response } = await uploadThroughUi(p, "cp4b-analyst.spdx.json", SPDX);
  expect(request.headers()["content-type"]).toBe("application/json");
  expect(response.status()).toBe(201);
  const created = await response.json();
  expect(created.document_sha256).toBe(sha256(SPDX));                           // the raw bytes were the body
  expect(created.file_size).toBe(SPDX.length);
  expect(created).toMatchObject({ import_status: "completed", original_format: "spdx", serialization: "json", specification_version: "2.3",
                                  project_id: SEED.project_a, asset_id: null, imported_by_id: SEED.users.analyst.id });
  await expect(p.getByTestId("sbom-upload-success")).toContainText("cp4b-analyst-sbom");
  expectOnlyBackend(traffic);
  await context.close();
});

test("the tests talked only to the isolated backend", async () => {
  expect(API).toMatch(/^http:\/\/127\.0\.0\.1:8010$/);
});
