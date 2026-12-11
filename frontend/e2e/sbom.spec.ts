/**
 * SBOM Management screens (checkpoint 4A) against a mocked API (e2e/fixtures.ts).
 *
 * Disabled (the default backend): GET /api/v1/modules is 404, no SBOM
 * navigation appears, a bookmarked SBOM page shows "not enabled" and no
 * /api/v1/sbom request is ever made. Enabled: discovery lists "sbom" and the
 * overview, documents, upload, detail, components, dependencies and download
 * flows run against mocked responses shaped like backend/app/modules/sbom/schemas.py.
 *
 * These are mocked browser tests: they prove the UI's requests and rendering,
 * not the live backend (which has its own PostgreSQL tests).
 */
import { writeFileSync } from "node:fs";
import { expect, test, type Page, type Request } from "@playwright/test";
import { API, fakeAccessToken, health, mockApi, type MockApi, expandSidebarGroups } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];

const ORG = "aaaaaaaa-0000-4000-8000-000000000001";
const STAMP = "2026-11-27T10:00:00Z";
const CLIENT_ID = "33333333-0000-4000-8000-000000000001";
const PROJECT_ID = "44444444-0000-4000-8000-000000000001";
const ASSET_ID = "55555555-0000-4000-8000-000000000001";
const DOC_ID = "dddddddd-0000-4000-8000-000000000001";
const FAILED_ID = "dddddddd-0000-4000-8000-000000000002";
const COMP_A = "cccccccc-0000-4000-8000-000000000001";
const COMP_B = "cccccccc-0000-4000-8000-000000000002";

const user = (role: "admin" | "viewer") => ({
  id: `00000000-0000-4000-8000-0000000000${role === "admin" ? "a1" : "c1"}`, email: `${role}@acme.test`, full_name: `Acme ${role}`, role,
  is_active: true, organization_id: ORG, created_at: STAMP,
});
const client = {
  id: CLIENT_ID, name: "Acme Retail", industry: null, contact_name: null, contact_email: null, notes: null, website: null, phone: null,
  country: null, city: null, description: null, status: "active", created_by_id: null, created_at: STAMP, updated_at: STAMP,
};
const project = {
  id: PROJECT_ID, client_id: CLIENT_ID, name: "Storefront VAPT", code: "ACME-VAPT-01", project_type: null, priority: "high",
  description: null, status: "active", start_date: null, end_date: null, created_by_id: null, created_at: STAMP, updated_at: STAMP,
};
const asset = {
  id: ASSET_ID, project_id: PROJECT_ID, name: "Storefront", asset_type: "web_application", target: "https://shop.acme.test",
  description: null, attributes: {}, is_in_scope: true, created_at: STAMP, updated_at: STAMP,
};
const summary = (over: Record<string, unknown> = {}) => ({
  id: DOC_ID, project_id: PROJECT_ID, asset_id: ASSET_ID, file_name: "storefront.cdx.json", media_type: "application/json", file_size: 4096,
  document_sha256: "ab".repeat(32), original_format: "cyclonedx", serialization: "json", specification_version: "1.6",
  document_name: "storefront", import_status: "completed", validation_status: "valid_with_warnings", component_count: 2, dependency_count: 2,
  imported_by_id: user("admin").id, imported_at: STAMP, archived_at: null, ...over,
});
const failed = summary({ id: FAILED_ID, file_name: "broken.json", document_name: null, original_format: "cyclonedx", import_status: "failed",
                         validation_status: "invalid", component_count: 0, dependency_count: 0 });
const detail = {
  ...summary(), document_serial_number: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", document_namespace: null, document_version: 2,
  source_created_at: STAMP, created_at: STAMP, updated_at: STAMP,
  provenance: { primary_component_reference: "storefront", tools: [{ name: "example-sbom-generator", version: "2.1.0" }] },
  validation_errors: [], validation_warnings: [{ code: "unresolved_reference", message: "reference 'pkg:npm/ghost@1' does not match any element of the document", path: "/dependencies/1/dependsOn/0" }],
};
const component = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, sbom_document_id: DOC_ID, ordinal: id === COMP_A ? 0 : 1, source_reference: name, identity_key: "f".repeat(64), name, version: "1.0.0",
  group_name: null, component_type: "library", purl: `pkg:npm/${name}@1.0.0`, cpe: null, supplier: null, publisher: null, description: null,
  licenses: [{ kind: "id", value: "MIT", source: "declared" }], checksums: [{ algorithm: "SHA-256", value: "ab".repeat(32) }],
  external_references: [], component_metadata: {}, ...over,
});
const dependencies = [
  { id: "eeeeeeee-0000-4000-8000-000000000001", sbom_document_id: DOC_ID, source_component_id: COMP_A, target_component_id: COMP_B,
    source_reference: "storefront", target_reference: "lodash", relationship_type: "depends_on", resolution_status: "resolved",
    dependency_metadata: { original_type: "dependsOn", recognised: true } },
  { id: "eeeeeeee-0000-4000-8000-000000000002", sbom_document_id: DOC_ID, source_component_id: COMP_A, target_component_id: null,
    source_reference: "storefront", target_reference: "pkg:npm/ghost@1", relationship_type: "depends_on", resolution_status: "unresolved_target",
    dependency_metadata: { original_type: "dependsOn", recognised: true, target_kind: "unknown" } },
];
const page = <T>(items: T[], total = items.length, limit = 25, offset = 0) => ({ items, total, limit, offset });
const SBOM = "/api/v1/sbom/documents";

function shell(role: "admin" | "viewer", sbomEnabled: boolean): Handlers {
  return {
    ...health,
    "POST /api/v1/auth/refresh": () => ({ status: 401, json: { detail: "No session" } }),
    "GET /api/v1/auth/registration": () => ({ json: { enabled: false } }),
    "POST /api/v1/auth/login": () => ({ json: { access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 } }),
    "GET /api/v1/auth/me": () => ({ json: user(role) }),
    "GET /api/v1/notifications/count": () => ({ json: { unread: 0 } }),
    "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
    "GET /api/v1/clients": () => ({ json: [client] }),
    [`GET /api/v1/clients/${CLIENT_ID}/projects`]: () => ({ json: [project] }),
    [`GET /api/v1/projects/${PROJECT_ID}`]: () => ({ json: { ...project, my_access: role === "viewer" ? "read" : "write" } }),
    [`GET /api/v1/projects/${PROJECT_ID}/assets`]: () => ({ json: [asset] }),
    ...(sbomEnabled ? {
      "GET /api/v1/modules": () => ({ json: { modules: [{ key: "sbom", name: "SBOM Management", description: "Software Bill of Materials management and ingestion", version: "0.1.0" }] } }),
    } : {}),
  };
}

const sbomApi = (documents: unknown[]): Handlers => ({
  [`GET ${SBOM}`]: () => ({ json: page(documents) }),
  [`GET ${SBOM}/${DOC_ID}`]: () => ({ json: detail }),
  [`GET ${SBOM}/${DOC_ID}/components`]: () => ({ json: page([component(COMP_A, "storefront", { component_metadata: { primary: true } }), component(COMP_B, "lodash")], 2, 50) }),
  [`GET ${SBOM}/${DOC_ID}/dependencies`]: () => ({ json: page(dependencies, 2, 50) }),
});

const go = (p: Page, hash: string) => p.evaluate((h) => { window.location.hash = h; }, hash);
const sbomCalls = (api: MockApi) => api.calls.filter((c) => c.path.startsWith("/api/v1/sbom"));

async function signIn(p: Page, role: "admin" | "viewer", handlers: Handlers, hash: string,
                      extraRoutes?: (p: Page) => Promise<void>): Promise<MockApi> {
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, PROJECT_ID);
  const api = await mockApi(p, handlers);
  // Routes registered later take precedence over the general mock.
  if (extraRoutes) await extraRoutes(p);
  await p.setViewportSize({ width: 1400, height: 900 });
  await p.goto(`/${hash}`);
  await p.getByLabel(/e-?mail/i).fill(user(role).email);
  await p.locator("#login-password").fill("not-a-real-password");
  await p.getByRole("button", { name: "Sign in" }).click();
  return api;
}

// ---------------------------------------------------------------- disabled (default)

test("SBOM disabled: no navigation, a bookmarked page says not enabled, and no SBOM request is made", async ({ page: p }) => {
  const api = await signIn(p, "admin", { ...shell("admin", false), ...sbomApi([summary()]) }, "#/sbom-documents");
  await expect(p.getByText("This module is not enabled")).toBeVisible();
  const nav = p.getByRole("navigation").first();
  await expect(nav.getByText("SBOM Overview")).toHaveCount(0);
  await expandSidebarGroups(p);
  await expect(nav.getByText("Projects")).toBeVisible();
  await go(p, "#/projects");
  await expect(p.getByRole("heading", { name: "Projects", exact: true })).toBeVisible();
  expect(api.calls.filter((c) => c.path === "/api/v1/modules").length).toBeGreaterThanOrEqual(1);
  expect(sbomCalls(api)).toEqual([]);
});

// ---------------------------------------------------------------- enabled

test("SBOM enabled: navigation appears and an empty project shows the empty state", async ({ page: p }) => {
  const api = await signIn(p, "admin", { ...shell("admin", true), ...sbomApi([]) }, "#/sbom-overview");
  await expandSidebarGroups(p);
  const nav = p.getByRole("navigation").first();
  for (const label of ["SBOM Overview", "SBOM Documents", "SBOM Components", "SBOM Dependencies"]) await expect(nav.getByText(label)).toBeVisible();
  await expect(p.getByText("No SBOM documents yet")).toBeVisible();
  await expect(p.getByRole("button", { name: "Upload the first SBOM" })).toBeVisible();
  const call = sbomCalls(api)[0];
  expect(call.path).toBe(SBOM);
  expect(api.unexpected.filter((u) => u.includes("/sbom") || u.includes("/modules"))).toEqual([]);
});

test("overview shows a loading state, then exact totals and recent documents", async ({ page: p }) => {
  const handlers = { ...shell("admin", true), ...sbomApi([summary(), failed]) };
  const delayedList = (page_: Page) => page_.route(`${API}${SBOM}?*`, async (route) => {
    const status = new URL(route.request().url()).searchParams.get("import_status");
    await new Promise((r) => setTimeout(r, 600));
    const items = status === "completed" ? [summary()] : status === "failed" ? [failed] : [summary(), failed];
    await route.fulfill({ status: 200, headers: { "access-control-allow-origin": "http://127.0.0.1:4173", "access-control-allow-credentials": "true", "content-type": "application/json" },
                          body: JSON.stringify(page(items)) });
  });
  await signIn(p, "admin", handlers, "#/sbom-overview", delayedList);
  await expect(p.getByRole("status").filter({ hasText: "Loading SBOM overview" })).toBeAttached();   // screen-reader label of the skeleton
  const kpis = p.getByTestId("sbom-kpis");
  await expect(kpis).toContainText("SBOM documents2");
  await expect(kpis).toContainText("Imported1");
  await expect(kpis).toContainText("Failed imports1");
  await expect(kpis).toContainText("Imported with warnings1");
  await expect(p.getByRole("button", { name: /storefront/ })).toBeVisible();
});

test("documents: filters, pagination and search use the real query parameters", async ({ page: p }) => {
  const api = await signIn(p, "admin", { ...shell("admin", true),
    [`GET ${SBOM}`]: (route) => {
      const q = new URL(route.request().url()).searchParams;
      if (q.get("import_status") === "failed") return { json: page([failed]) };
      return { json: page([summary()], 60, Number(q.get("limit")), Number(q.get("offset"))) };
    } }, "#/sbom-documents");
  const table = p.getByRole("table", { name: "SBOM documents" });
  await expect(table.getByText("storefront", { exact: true })).toBeVisible();
  await expect(table).toContainText("CycloneDX JSON");
  await expect(table).toContainText("Imported with warnings");
  await p.getByRole("button", { name: /next/i }).click();
  await expect.poll(() => sbomCalls(api).some((c) => c.path === SBOM)).toBe(true);
  await p.getByLabel("Import status").selectOption("failed");
  await expect(table.getByText("broken.json")).toBeVisible();
  await p.getByRole("textbox", { name: "Search", exact: true }).fill("zzz-no-match");
  await expect(p.getByText("No matching documents")).toBeVisible();
  await expect(p.getByTestId("sbom-search-scope")).toBeVisible();
  const queries = await p.evaluate(() => performance.getEntriesByType("resource").map((e) => e.name).filter((n) => n.includes("/api/v1/sbom/documents?")));
  expect(queries.some((q) => q.includes("offset=25"))).toBe(true);                 // pagination
  expect(queries.some((q) => q.includes("import_status=failed"))).toBe(true);       // server-side status filter
  expect(queries.some((q) => q.includes("limit=200"))).toBe(true);                  // search loads the most recent 200
  expect(queries.every((q) => q.includes(`project_id=${PROJECT_ID}`) && !/organi[sz]ation/.test(q))).toBe(true);
});

async function openUpload(p: Page) {
  await p.getByRole("button", { name: "Upload SBOM" }).first().click();
  await expect(p.getByRole("dialog", { name: "Upload SBOM" })).toBeVisible();
}

test("upload success: the raw file is the body, never multipart, with project and asset in the query", async ({ page: p }) => {
  await signIn(p, "admin", { ...shell("admin", true), ...sbomApi([summary()]),
    [`POST ${SBOM}`]: () => ({ status: 201, json: detail }) }, "#/sbom-documents");
  await openUpload(p);
  const content = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}';
  await p.getByTestId("sbom-file-input").setInputFiles({ name: "storefront.cdx.json", mimeType: "application/json", buffer: Buffer.from(content) });
  await expect(p.getByTestId("sbom-selected-file")).toHaveText("storefront.cdx.json");
  await p.getByLabel("Asset (optional)").selectOption(ASSET_ID);
  const request = p.waitForRequest((r: Request) => r.method() === "POST" && r.url().includes(SBOM));
  await p.getByRole("button", { name: "Upload and import" }).click();
  const req = await request;
  const q = new URL(req.url()).searchParams;
  expect(Object.fromEntries(q)).toEqual({ project_id: PROJECT_ID, asset_id: ASSET_ID, file_name: "storefront.cdx.json" });
  expect(req.headers()["content-type"]).toBe("application/json");
  expect(req.headers()["authorization"]).toMatch(/^Bearer /);
  expect(req.postData()).toBe(content);
  const success = p.getByTestId("sbom-upload-success");
  await expect(success).toContainText("Imported storefront");
  await expect(success).toContainText("2 components");
  await expect(success).toContainText("unresolved_reference");
});

test("upload failure, duplicate and oversized file are shown clearly", async ({ page: p }, testInfo) => {
  let mode: "failed" | "duplicate" = "failed";
  const api = await signIn(p, "admin", { ...shell("admin", true), ...sbomApi([summary()]),
    [`POST ${SBOM}`]: () => mode === "failed"
      ? { status: 422, json: { detail: { message: "The SBOM could not be imported; the attempt was recorded without the file.", document_id: FAILED_ID,
          import_status: "failed", validation_status: "invalid", detected_format: "cyclonedx", specification_version: "1.6",
          errors: [{ code: "missing_field", message: "required value 'name' is missing", path: "/components/0/name" }], warnings: [] } } }
      : { status: 409, json: { detail: { message: "This SBOM document is already imported in this project", existing_document_id: DOC_ID } } },
  }, "#/sbom-documents");
  await openUpload(p);
  const input = p.getByTestId("sbom-file-input");
  await input.setInputFiles({ name: "broken.json", mimeType: "application/json", buffer: Buffer.from('{"bomFormat":"CycloneDX"}') });
  await p.getByRole("button", { name: "Upload and import" }).click();
  const error = p.getByTestId("sbom-upload-error");
  await expect(error).toContainText("Import failed");
  await expect(error).toContainText("missing_field");
  await expect(error).toContainText("recorded (status failed) without keeping the file");

  mode = "duplicate";
  await p.getByRole("button", { name: "Upload and import" }).click();
  await expect(error).toContainText("Already imported");
  await expect(p.getByRole("button", { name: "Open the existing document" })).toBeVisible();

  const posts = () => api.calls.filter((c) => c.method === "POST" && c.path === SBOM).length;
  const before = posts();
  const huge = testInfo.outputPath("huge.json");                                  // test-results/ (git-ignored), removed by Playwright
  writeFileSync(huge, Buffer.alloc(50 * 1024 * 1024 + 1, 32));
  await input.setInputFiles(huge);
  await expect(p.getByRole("alert").filter({ hasText: "SBOM uploads are limited to 50.0 MiB" })).toBeVisible();
  await expect(p.getByRole("button", { name: "Upload and import" })).toBeDisabled();
  expect(posts()).toBe(before);                                                   // nothing was sent
});

test("document detail: overview, components, dependencies, validation, provenance and download", async ({ page: p }) => {
  await signIn(p, "admin", { ...shell("admin", true), ...sbomApi([summary()]) }, `#/sbom-documents/${DOC_ID}`);
  await expect(p.getByRole("heading", { name: "storefront" })).toBeVisible();
  await expect(p.getByText("ab".repeat(32))).toBeVisible();                       // SHA-256
  const main = p.getByRole("main");
  await expect(main.getByText("Storefront VAPT")).toBeVisible();                  // project
  await expect(main.getByText("Storefront", { exact: true })).toBeVisible();      // asset name

  await p.getByRole("tab", { name: "Components" }).click();
  const components = p.getByRole("table", { name: "SBOM components" });
  await expect(components).toContainText("lodash");
  await expect(components).toContainText("pkg:npm/lodash@1.0.0");
  await expect(components).toContainText("Primary component");
  await expect(p).toHaveURL(new RegExp(`#/sbom-documents/${DOC_ID}/components$`));

  await p.getByRole("tab", { name: "Dependencies" }).click();
  const deps = p.getByRole("table", { name: "SBOM dependency relationships" });
  await expect(deps).toContainText("pkg:npm/ghost@1");
  await expect(deps).toContainText("Target not in document");
  await expect(deps.getByLabel("Unresolved")).toHaveCount(1);

  await p.getByRole("tab", { name: /Validation/ }).click();
  await expect(p.getByText("unresolved_reference")).toBeVisible();
  await p.getByRole("tab", { name: "Provenance" }).click();
  await expect(p.getByText("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79")).toBeVisible();
  await expect(p.getByText("primary component reference")).toBeVisible();

  await p.route(`${API}${SBOM}/${DOC_ID}/download`, (route) => route.fulfill({
    status: 200, body: '{"bomFormat":"CycloneDX"}',
    headers: { "access-control-allow-origin": "http://127.0.0.1:4173", "access-control-allow-credentials": "true",
               "access-control-expose-headers": "content-disposition", "content-type": "application/vnd.cyclonedx+json",
               "content-disposition": 'attachment; filename="storefront.cdx.json"' } }));
  const download = p.waitForEvent("download");
  const request = p.waitForRequest((r) => r.url().endsWith(`${SBOM}/${DOC_ID}/download`));
  await p.getByRole("button", { name: "Download" }).click();
  expect((await request).headers()["authorization"]).toMatch(/^Bearer /);
  expect((await download).suggestedFilename()).toBe("storefront.cdx.json");
});

test("components and dependencies pages work in the context of one chosen document", async ({ page: p }) => {
  await signIn(p, "admin", { ...shell("admin", true), ...sbomApi([summary()]) }, "#/sbom-components");
  await expect(p.getByText("Choose an SBOM document")).toBeVisible();
  await p.getByLabel("SBOM document").selectOption(DOC_ID);
  await expect(p).toHaveURL(new RegExp(`#/sbom-components/${DOC_ID}$`));
  await expect(p.getByRole("table", { name: "SBOM components" })).toContainText("storefront");
  await p.getByLabel("Filter components on this page").fill("lod");
  await expect(p.getByText("1 of 2 components on this page match")).toBeVisible();
  await go(p, `#/sbom-dependencies/${DOC_ID}`);
  await expect(p.getByRole("table", { name: "SBOM dependency relationships" })).toContainText("Resolved");
  await expect(p.getByText("A combined inventory across all SBOMs of a project is planned and not available yet.")).toBeVisible();
});

test("viewer: read-only (no upload), download still offered", async ({ page: p }) => {
  const api = await signIn(p, "viewer", { ...shell("viewer", true), ...sbomApi([summary(), failed]) }, "#/sbom-documents");
  const table = p.getByRole("table", { name: "SBOM documents" });
  await expect(table.getByText("storefront", { exact: true })).toBeVisible();
  await expect(p.getByRole("button", { name: "Upload SBOM" })).toHaveCount(0);
  await expect(table.getByRole("button", { name: "Download" })).toHaveCount(1);   // failed imports keep no file
  expect(api.calls.filter((c) => c.method !== "GET" && !c.path.startsWith("/api/v1/auth/"))).toEqual([]);
});

test("an API error on the SBOM list shows an error state with retry", async ({ page: p }) => {
  await signIn(p, "admin", { ...shell("admin", true), [`GET ${SBOM}`]: () => ({ status: 500, json: { detail: "Internal Server Error" } }) },
               "#/sbom-documents");
  await expect(p.getByRole("alert").filter({ hasText: "Something went wrong" })).toContainText(/Internal Server Error|Request failed/);
  await expect(p.getByRole("button", { name: "Retry" })).toBeVisible();
});
