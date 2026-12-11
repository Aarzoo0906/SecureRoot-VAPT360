/**
 * Container image scanning (Phase 3) against a MOCKED API (e2e/fixtures.ts): module gating, the image list
 * `#/container-images`, queueing a scan with the container profile, the image detail (tabs, SBOM import, image-scoped
 * vulnerabilities, export) and registry administration `#/container-registries`.
 *
 * Responses are shaped like backend/app/modules/container/schemas.py. Every test asserts that no unplanned endpoint
 * was called, nothing went to another origin, and injected markup never executed. Mocked browser tests prove the
 * UI's requests and rendering, NOT the live backend (backend/tests/test_container_scanning.py covers PostgreSQL).
 */
import { expect as baseExpect, test, type Page, type Route } from "@playwright/test";
import { fakeAccessToken, health, mockApi, type MockApi, expandSidebarGroups } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];
const expect = baseExpect.configure({ timeout: 15_000 });

const APP_ORIGIN = "http://127.0.0.1:4173";
const API = "http://127.0.0.1:8000";
const ORG = "aaaaaaaa-0000-4000-8000-000000000001";
const STAMP = "2026-12-04T10:00:00Z";
const CLIENT_ID = "33333333-0000-4000-8000-000000000001";
const PROJECT = "44444444-0000-4000-8000-000000000001";
const ASSET = "55555555-0000-4000-8000-000000000001";
const RESULT = "66666666-0000-4000-8000-000000000001";
const DOC = "77777777-0000-4000-8000-000000000001";
const PROFILE = "7b1d4a0e-0008-4f2a-9c1e-000000000008";
const REG = "88888888-0000-4000-8000-000000000001";
const D1 = "sha256:" + "1".repeat(64);
const C = "/api/v1/container";
const XSS = "<img src=x onerror=\"window.__xss=1\">app";

type Role = "admin" | "analyst" | "viewer";
const user = (role: Role) => ({
  id: `00000000-0000-4000-8000-0000000000${{ admin: "a1", analyst: "b1", viewer: "c1" }[role]}`, email: `${role}@acme.example.com`,
  full_name: `Acme ${role}`, role, is_active: true, organization_id: ORG, created_at: STAMP,
});
const client = { id: CLIENT_ID, name: "Acme Retail", industry: null, contact_name: null, contact_email: null, notes: null, website: null,
                 phone: null, country: null, city: null, description: null, status: "active", created_by_id: null, created_at: STAMP, updated_at: STAMP };
const project = { id: PROJECT, client_id: CLIENT_ID, name: "Storefront VAPT", code: null, project_type: null, priority: "high", description: null,
                  status: "active", start_date: null, end_date: null, created_by_id: null, created_at: STAMP, updated_at: STAMP };

const result = (over: Record<string, unknown> = {}) => ({
  id: RESULT, scan_job_id: "99999999-0000-4000-8000-000000000001", image_reference: "ghcr.io/org/app:1.0", tag: "1.0", requested_digest: null,
  resolved_digest: D1, index_digest: D1, manifest_digest: D1, config_digest: D1, manifest_media_type: "application/vnd.oci.image.manifest.v1+json",
  platform: "linux/amd64", layer_count: 3, compressed_bytes: 3_145_728, uncompressed_bytes: 9_437_184, scanner: "syft-image",
  scanner_version: "1.57.2", sbom_format: "cyclonedx-json", sbom_sha256: "b".repeat(64), sbom_size: 2048, import_status: "pending",
  import_error_code: null, sbom_document_id: null, imported_at: null, created_at: STAMP, digest_changed: false, ...over,
});
const summary = (over: Record<string, unknown> = {}) => ({
  asset_id: ASSET, name: XSS, reference: "ghcr.io/org/app:1.0", registry: "ghcr.io", repository: "org/app", tag: "1.0", pinned_digest: null,
  registry_status: "ok", criticality: "high", exposure: "internet_facing", current_digest: null, sbom_document_id: null, component_count: null,
  latest_result: result(), latest_job: { id: "99999999-0000-4000-8000-000000000001", status: "completed", outcome: "succeeded",
                                         error_message: null, created_at: STAMP, started_at: STAMP, finished_at: STAMP }, ...over,
});
const imported = () => summary({ current_digest: D1, sbom_document_id: DOC, component_count: 3,
                                 latest_result: result({ import_status: "imported", sbom_document_id: DOC, imported_at: STAMP }) });
const registry = (over: Record<string, unknown> = {}) => ({
  id: REG, name: "GitHub", host: "ghcr.io", auth_mode: "anonymous", credential_ref: null, is_enabled: true, operator_allowed: true,
  created_at: STAMP, updated_at: STAMP, ...over,
});
const vulnPage = {
  analysis: { id: "a1", project_id: PROJECT, status: "completed", requested_at: STAMP, started_at: STAMP, completed_at: STAMP, failed_at: null,
              error_code: null, active_document_count: 1, latest_document_imported_at: STAMP, catalogue_snapshot_at: STAMP, catalogue_record_count: 2,
              component_count: 4, identified_component_count: 3, unidentified_component_count: 1, confirmed_match_count: 1, probable_match_count: 0,
              insufficient_match_count: 0, no_match_count: 1 },
  items: [{ canonical_id: "CVE-2023-5678", best_match_class: "confirmed", component_count: 1, confirmed: 1, probable: 0, insufficient: 0,
            sources: ["osv"], max_cvss_score: 5.3, severity_score: 5.3, severity_origin: "source", max_calculated_score: null, severity: "medium",
            summary: "<script>window.__xss=2</script>openssl DH", risk: { level: "high", score: 61, provisional: false },
            exploit: { kev: false, epss: 0.02 }, vex: null, findings: { linked: 0, open: 0 } }],
  total: 1, limit: 200, offset: 0, summary: null,
};

interface Server { api: MockApi; posts: Array<{ path: string; body: unknown; query: URLSearchParams }>; queries: Record<string, URLSearchParams[]>;
                   images: Record<string, unknown>[]; image: Record<string, unknown>; registries: Record<string, unknown>[]; external: string[]; downloads: string[] }

const json = (body: unknown, status = 200) => ({ status, json: body });
const q = (route: Route) => new URL(route.request().url()).searchParams;

function handlers(role: Role, s: Server, modules: string[]): Handlers {
  const post = (path: string) => (route: Route, body: unknown) => { s.posts.push({ path, body, query: q(route) }); };
  const h: Handlers = {
    ...health,
    "POST /api/v1/auth/refresh": () => json({ detail: "No session" }, 401),
    "GET /api/v1/auth/registration": () => json({ enabled: false }),
    "POST /api/v1/auth/login": () => json({ access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 }),
    "GET /api/v1/auth/me": () => json(user(role)),
    "GET /api/v1/notifications/count": () => json({ unread: 0 }),
    "GET /api/v1/workers/status": () => json({ status: "healthy", workers: [] }),
    "GET /api/v1/clients": () => json([client]),
    [`GET /api/v1/clients/${CLIENT_ID}/projects`]: () => json([project]),
    [`GET /api/v1/projects/${PROJECT}`]: () => json({ ...project, my_access: role === "viewer" ? "read" : "write" }),
    "GET /api/v1/modules": () => json({ modules: modules.map((key) => ({ key, name: key, description: key, version: "0.1.0" })) }),
  };
  if (!modules.includes("container-scanning")) return h;
  h[`GET ${C}/images`] = (route) => { (s.queries.images ??= []).push(q(route)); return json({ items: s.images, total: s.images.length,
                                                                                               feature: { enabled: true, operator_registries: true } }); };
  h[`GET ${C}/images/${ASSET}`] = () => json({ ...s.image, results: [s.image.latest_result], digests: [], jobs: [] });
  h["GET /api/v1/scan-profiles"] = (route) => { (s.queries.profiles ??= []).push(q(route));
    return json([{ id: PROFILE, key: "container-image-sbom", name: "Container image", description: null, module: "container", scanner_adapter: "syft-image",
                   adapter_implemented: true, supported_asset_types: ["container_image"], config: { platform: "linux/amd64" }, is_enabled: true,
                   created_at: STAMP, updated_at: STAMP }]); };
  h[`POST /api/v1/projects/${PROJECT}/scan-jobs`] = (route, body) => { post("scan-jobs")(route, body);
    return json({ id: "99999999-0000-4000-8000-000000000002", project_id: PROJECT, asset_id: ASSET, profile_id: PROFILE, module: "container",
                  scanner: "syft-image", status: "queued", config: {}, created_at: STAMP }, 201); };
  h[`POST ${C}/scan-results/${RESULT}/import`] = (route, body) => { post("import")(route, body); s.image = imported();
    return json({ result: result({ import_status: "imported", sbom_document_id: DOC }), document_id: DOC, archived_document_ids: [],
                  analysis: { started: true, analysis_id: "a2", code: null } }); };
  h["GET /api/v1/sbom/vulnerabilities"] = (route) => { (s.queries.vulns ??= []).push(q(route)); return json(vulnPage); };
  h[`GET ${C}/images/${ASSET}/vulnerabilities/export`] = (route) => { s.downloads.push(q(route).get("format") ?? ""); return json({ rows: [] }); };
  h[`GET ${C}/registries`] = () => json(s.registries);
  h[`POST ${C}/registries`] = (route, body) => { post("registries")(route, body); s.registries = [registry(body as Record<string, unknown>)];
                                                   return json(s.registries[0], 201); };
  // 2026-12-10: registry details (ownership, effective status, derived activity; no credential material).
  h[`GET ${C}/registries/${REG}`] = () => json({ ...registry({ auth_mode: "secret_ref", credential_ref: "ghcr-acme" }),
    organization_id: "11111111-1111-4111-8111-111111111111", status: "ok", image_count: 2, successful_scan_count: 3,
    last_successful_access_at: STAMP,
    latest_job: { id: "j2", project_id: PROJECT, image_reference: "ghcr.io/acme/shop:2.0", status: "failed", outcome: "failure",
                  error_message: "authentication_failed: the registry refused the credentials", created_at: STAMP, finished_at: STAMP },
    latest_failure: { id: "j2", project_id: PROJECT, image_reference: "ghcr.io/acme/shop:2.0", status: "failed", outcome: "failure",
                      error_message: "authentication_failed: the registry refused the credentials", created_at: STAMP, finished_at: STAMP } });
  return h;
}

async function open(p: Page, { role = "analyst", hash = "#/container-images", modules = ["sbom", "sbom-vulnerabilities", "container-scanning"] }: {
  role?: Role; hash?: string; modules?: string[];
} = {}): Promise<Server> {
  const s: Server = { api: undefined as unknown as MockApi, posts: [], queries: {}, images: [summary()], image: summary(), registries: [registry()],
                      external: [], downloads: [] };
  p.on("request", (r) => {
    const url = r.url();
    if (/^https?:/.test(url) && !url.startsWith(APP_ORIGIN) && !url.startsWith(API)) s.external.push(url);
  });
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, PROJECT);
  s.api = await mockApi(p, handlers(role, s, modules));
  await p.setViewportSize({ width: 1400, height: 900 });
  await p.goto(`/${hash}`);
  await p.getByLabel(/e-?mail/i).fill(user(role).email);
  await p.locator("#login-password").fill("not-a-real-password");
  await p.getByRole("button", { name: "Sign in" }).click();
  return s;
}

const clean = async (p: Page, s: Server) => {
  expect(s.api.unexpected).toEqual([]);
  expect(s.external).toEqual([]);
  expect(await p.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
};
const containerCalls = (s: Server) => s.api.calls.filter((c) => c.path.startsWith(C));

test("container pages are hidden and never called while the module is not enabled", async ({ page: p }) => {
  const s = await open(p, { modules: ["sbom", "sbom-vulnerabilities"] });
  await expect(p.getByText(/not enabled/i).first()).toBeVisible();
  await expect(p.getByRole("navigation").first().getByText("Container Images")).toHaveCount(0);
  expect(containerCalls(s)).toEqual([]);
  await clean(p, s);
});

test("the image list shows registry and scan state and queues a scan with the container profile", async ({ page: p }) => {
  const s = await open(p);
  await expandSidebarGroups(p);
  await expect(p.getByRole("navigation").first().getByText("Container Images")).toBeVisible();
  const table = p.getByRole("table", { name: "Container images" });
  await expect(table.getByText("ghcr.io/org/app:1.0")).toBeVisible();
  await expect(table.getByText(XSS)).toBeVisible();                                    // rendered as text, never as markup
  await expect(table.getByText("Registry allowed")).toBeVisible();
  await expect(table.getByText("Import pending")).toBeVisible();
  expect(s.queries.images[0].get("project_id")).toBe(PROJECT);
  await table.getByRole("button", { name: "Scan" }).click();
  await expect(p.getByText(/Scan queued/)).toBeVisible();
  expect(s.queries.profiles[0].get("module")).toBe("container");
  expect(s.posts.find((x) => x.path === "scan-jobs")?.body).toEqual({ asset_id: ASSET, profile_id: PROFILE });
  await clean(p, s);
});

test("the image detail imports the SBOM, then shows image-scoped vulnerabilities and exports them", async ({ page: p }) => {
  const s = await open(p, { hash: `#/container-images/${ASSET}` });
  await expect(p.getByRole("heading", { name: XSS })).toBeVisible();
  await expect(p.getByText("3.0 MiB / 9.0 MiB")).toBeVisible();
  await p.getByRole("button", { name: "Import SBOM and analyse" }).click();
  await expect(p.getByText(/Image SBOM imported\. Vulnerability analysis started\./)).toBeVisible();
  const imp = s.posts.find((x) => x.path === "import");
  expect(imp?.query.get("project_id")).toBe(PROJECT);
  expect(imp?.query.get("analyse")).toBe("true");
  await p.getByRole("tab", { name: "Vulnerabilities", exact: true }).click();
  await expect(p).toHaveURL(new RegExp(`#/container-images/${ASSET}/vulnerabilities`));
  const vulns = p.getByRole("table", { name: "Image vulnerabilities" });
  await expect(vulns.getByText("CVE-2023-5678")).toBeVisible();
  expect(s.queries.vulns.at(-1)?.get("document_id")).toBe(DOC);
  expect(s.queries.vulns.at(-1)?.get("sort")).toBe("risk");
  await p.getByRole("button", { name: "CSV" }).click();
  await expect.poll(() => s.downloads).toEqual(["csv"]);
  await vulns.getByText("CVE-2023-5678").click();
  await expect(p).toHaveURL(/#\/sbom-vulnerabilities\/CVE-2023-5678/);
  await clean(p, s);
});

test("viewers read images and registries but get no scan, import or registry actions", async ({ page: p }) => {
  const s = await open(p, { role: "viewer", hash: `#/container-images/${ASSET}` });
  await expect(p.getByRole("heading", { name: XSS })).toBeVisible();
  await expect(p.getByRole("button", { name: "Scan image" })).toHaveCount(0);
  await expect(p.getByRole("button", { name: "Import SBOM and analyse" })).toHaveCount(0);
  await p.goto(`/#/container-registries`);
  await expect(p.getByRole("table", { name: "Container registries" }).getByText("ghcr.io")).toBeVisible();
  await expect(p.getByRole("button", { name: "Add registry" })).toHaveCount(0);
  expect(s.posts).toEqual([]);
  await clean(p, s);
});

test("an admin adds a private registry by secret name only; invalid hosts never reach the API", async ({ page: p }) => {
  const s = await open(p, { role: "admin", hash: "#/container-registries" });
  s.registries = [];
  await p.getByRole("button", { name: "Refresh" }).click();
  await p.getByRole("button", { name: "Add registry" }).first().click();
  await p.getByLabel("Name").fill("GitHub");
  await p.getByLabel("Registry host").fill("10.0.0.5");
  await p.getByLabel("Authentication").selectOption("secret_ref");
  await p.getByLabel("Secret name").fill("hunter2 password");
  await p.getByRole("button", { name: "Add registry" }).last().click();
  await expect(p.getByText(/public registry name/)).toBeVisible();
  await expect(p.getByText(/NAME of the operator's secret/)).toBeVisible();
  expect(s.posts).toEqual([]);
  await p.getByLabel("Registry host").fill("GHCR.io");
  await p.getByLabel("Secret name").fill("ghcr-acme");
  await p.getByRole("button", { name: "Add registry" }).last().click();
  await expect(p.getByText("Registry added.")).toBeVisible();
  expect(s.posts.find((x) => x.path === "registries")?.body).toEqual(
    { name: "GitHub", host: "ghcr.io", auth_mode: "secret_ref", credential_ref: "ghcr-acme", is_enabled: true });
  await clean(p, s);
});

test("registry details show ownership, status, last successful access and the latest error, never a credential", async ({ page: p }) => {
  const s = await open(p, { role: "viewer", hash: "#/container-registries" });
  await p.getByRole("button", { name: "Details of ghcr.io" }).click();
  const dialog = p.getByRole("dialog", { name: "Registry ghcr.io" });
  await expect(dialog.getByRole("definition").filter({ hasText: "Ready to scan" })).toBeVisible();
  await expect(dialog.getByText(/^Your organisation/)).toBeVisible();
  await expect(dialog.getByText("2 image assets reference this host")).toBeVisible();
  await expect(dialog.getByText(/wrong, expired or revoked/).first()).toBeVisible();
  await expect(dialog.getByText(/password|token/i)).toHaveCount(0);
  expect(s.posts).toEqual([]);
  await clean(p, s);
});
