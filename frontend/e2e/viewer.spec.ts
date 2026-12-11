/**
 * Viewer read-only experience (2026-11-25) against a mocked API
 * (e2e/fixtures.ts). A Viewer who is a member of one project reads its
 * projects, assets, scan jobs, findings and reports, never sees a write
 * control, always sees the "Read-only access" indicator, cannot open the
 * organisation or platform pages, and gets a not-found state for a project
 * they are not a member of. Every write endpoint is deliberately unmocked, so
 * any write attempt would show up in `unexpected`.
 */
import { expect, test, type Page } from "@playwright/test";
import { fakeAccessToken, health, mockApi, type MockApi, expandSidebarGroups } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];

const ORG = "aaaaaaaa-0000-4000-8000-000000000001";
const VIEWER = {
  id: "00000000-0000-4000-8000-0000000000cc", email: "vera@acme.test", full_name: "Vera Viewer", role: "viewer",
  is_active: true, organization_id: ORG, created_at: "2026-11-20T00:00:00Z",
};
const STAMP = "2026-11-20T10:00:00Z";
const CLIENT_ID = "33333333-0000-4000-8000-000000000001";
const PROJECT_ID = "44444444-0000-4000-8000-000000000001";
const OTHER_PROJECT_ID = "44444444-0000-4000-8000-000000000099";
const ASSET_ID = "55555555-0000-4000-8000-000000000001";
const PROFILE_ID = "66666666-0000-4000-8000-000000000001";
const JOB_ID = "77777777-0000-4000-8000-000000000001";
const FINDING_ID = "88888888-0000-4000-8000-000000000001";
const REPORT_ID = "99999999-0000-4000-8000-000000000001";

const client = {
  id: CLIENT_ID, name: "Acme Retail", industry: null, contact_name: null, contact_email: null, notes: null, website: null, phone: null,
  country: null, city: null, description: null, status: "active", created_by_id: null, created_at: STAMP, updated_at: STAMP,
};
const project = {
  id: PROJECT_ID, client_id: CLIENT_ID, name: "Storefront VAPT", code: "ACME-VAPT-01", project_type: null, priority: "high",
  description: "Web and API assessment", status: "active", start_date: null, end_date: null, created_by_id: null, created_at: STAMP, updated_at: STAMP,
};
const asset = {
  id: ASSET_ID, project_id: PROJECT_ID, name: "Storefront", asset_type: "web_application", target: "https://shop.acme.test",
  description: null, attributes: {}, is_in_scope: true, created_at: STAMP, updated_at: STAMP,
};
const profile = {
  id: PROFILE_ID, key: "web-baseline", name: "Web baseline", description: null, module: "web", scanner_adapter: "zap-baseline",
  adapter_implemented: true, supported_asset_types: ["web_application"], config: {}, is_enabled: true, created_at: STAMP, updated_at: STAMP,
};
// Queued and recorded under the viewer's own id: the Cancel button must still not appear (viewers cannot run scans).
const job = {
  id: JOB_ID, project_id: PROJECT_ID, asset_id: ASSET_ID, profile_id: PROFILE_ID, module: "web", scanner: "zap-baseline", status: "queued",
  config: {}, requested_by_id: VIEWER.id, authorization_id: null, scope_approval_id: null, queue_reference: null, worker_id: null,
  queued_at: STAMP, started_at: null, finished_at: null, cancelled_at: null, cancelled_by_id: null, error_message: null, outcome: null,
  cancel_requested_at: null, created_at: STAMP, updated_at: STAMP, finding_count: null, requested_by_name: "Asha Analyst",
  profile_key: "web-baseline", profile_name: "Web baseline",
};
const finding = {
  id: FINDING_ID, project_id: PROJECT_ID, asset_id: ASSET_ID,
  asset: { id: ASSET_ID, name: asset.name, asset_type: asset.asset_type, target: asset.target },
  title: "Missing Content-Security-Policy header", severity: "medium", severity_source: "scanner", scanner_severity: "medium",
  confidence: "high", status: "open", scanner: "zap-baseline", scanner_reference: "10038", location: "https://shop.acme.test/",
  cwe_id: "CWE-693", cve_ids: [], cvss_score: null, correlation_key: null, first_seen_at: STAMP, last_seen_at: STAMP,
  occurrence_count: 1, reopened_count: 0, status_changed_at: null, resolved_at: null, risk_accepted_until: null, created_at: STAMP, updated_at: STAMP,
};
const findingDetail = {
  ...finding, description: "The response does not set a Content-Security-Policy header.", remediation: "Set a restrictive policy.",
  references: [], cvss_version: null, cvss_vector: null, fingerprint: "abc123", fingerprint_version: 1, first_scan_job_id: JOB_ID,
  last_scan_job_id: JOB_ID, status_changed_by_id: null, evidence_excerpt: null, evidence_sha256: null, evidence_seen_at: null,
  evidence_scan_job_id: null, correlated_count: 0, project_name: project.name, comment_count: 1,
};
const comment = {
  id: "aaaaaaaa-1111-4000-8000-000000000001", finding_id: FINDING_ID, author_id: null, author_email: "asha@acme.test",
  author_name: "Asha Analyst", body: "Confirmed on the checkout page.", created_at: STAMP, redacted: false,
};
const report = {
  id: REPORT_ID, reference: "RPT-2026-0001", project_id: PROJECT_ID, report_type: "vulnerability_assessment", status: "completed",
  title: "Storefront VAPT report", filename: "storefront-vapt.pdf", generated_by_id: null, generated_at: STAMP, finding_count: 1,
  size_bytes: 20480, sha256: "f".repeat(64), expires_at: null, parameters: {},
};
const page1 = <T>(items: T[]) => ({ items, total: items.length, limit: 50, offset: 0 });

const viewerApi: Handlers = {
  ...health,
  "POST /api/v1/auth/refresh": () => ({ status: 401, json: { detail: "No session" } }),
  "GET /api/v1/auth/registration": () => ({ json: { enabled: false } }),
  "POST /api/v1/auth/login": () => ({ json: { access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 } }),
  "GET /api/v1/auth/me": () => ({ json: VIEWER }),
  "GET /api/v1/notifications/count": () => ({ json: { unread: 0 } }),
  "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
  // Read routes a project member may use (backend: viewer allowed when a member, otherwise 404).
  "GET /api/v1/clients": () => ({ json: [client] }),
  [`GET /api/v1/clients/${CLIENT_ID}/projects`]: () => ({ json: [project] }),
  [`GET /api/v1/projects/${PROJECT_ID}`]: () => ({ json: project }),
  [`GET /api/v1/projects/${OTHER_PROJECT_ID}`]: () => ({ status: 404, json: { detail: "Project not found" } }),
  [`GET /api/v1/projects/${OTHER_PROJECT_ID}/assets`]: () => ({ status: 404, json: { detail: "Project not found" } }),
  [`GET /api/v1/projects/${OTHER_PROJECT_ID}/authorizations`]: () => ({ status: 404, json: { detail: "Project not found" } }),
  [`GET /api/v1/projects/${PROJECT_ID}/assets`]: () => ({ json: [asset] }),
  [`GET /api/v1/projects/${PROJECT_ID}/authorizations`]: () => ({ json: [] }),
  [`GET /api/v1/projects/${PROJECT_ID}/scan-jobs`]: () => ({ json: [job] }),
  [`GET /api/v1/scan-jobs/${JOB_ID}`]: () => ({ json: job }),
  "GET /api/v1/scan-profiles": () => ({ json: [profile] }),
  "GET /api/v1/findings": () => ({ json: page1([finding]) }),
  [`GET /api/v1/findings/${FINDING_ID}`]: () => ({ json: findingDetail }),
  [`GET /api/v1/findings/${FINDING_ID}/history`]: () => ({ json: [] }),
  [`GET /api/v1/findings/${FINDING_ID}/occurrences`]: () => ({ json: page1([]) }),
  [`GET /api/v1/findings/${FINDING_ID}/comments`]: () => ({ json: page1([comment]) }),
  [`GET /api/v1/projects/${PROJECT_ID}/reports`]: () => ({ json: [report] }),
};

const expectNoUnexpected = (api: MockApi) => expect(api.unexpected, `unmocked: ${api.unexpected.join(", ")}`).toEqual([]);
const expectNoWrites = (api: MockApi) =>
  expect(api.calls.filter((c) => c.method !== "GET" && !c.path.startsWith("/api/v1/auth/")).map((c) => `${c.method} ${c.path}`)).toEqual([]);

/** Hash navigation keeps the in-memory session (a full reload would sign out). */
const go = (page: Page, hash: string) => page.evaluate((h) => { window.location.hash = h; }, hash);

async function signInAsViewer(page: Page, hash: string): Promise<MockApi> {
  const api = await mockApi(page, viewerApi);
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.goto(`/${hash}`);
  await page.getByLabel(/e-?mail/i).fill(VIEWER.email);
  await page.locator("#login-password").fill("not-a-real-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  return api;
}

test("viewer reads project data with no write controls and a read-only indicator", async ({ page }) => {
  const api = await signInAsViewer(page, "#/projects");

  // Read-only indicator in the top bar, on every tenant page.
  const badge = page.getByRole("status", { name: "Read-only access" });
  await expect(badge).toBeVisible();
  await expect(badge).toContainText("Read-only access");

  // Navigation: tenant pages only; never Organisation or Platform.
  const nav = page.getByRole("complementary", { name: "Primary navigation" });
  await expandSidebarGroups(page);
  for (const label of ["Dashboard", "Projects", "Assets", "Vulnerabilities", "Scan History", "Reports"]) {
    await expect(nav.getByRole("button", { name: label, exact: true })).toBeVisible();
  }
  for (const label of ["Organisation Profile", "Team Members", "Audit Activity", "Platform Overview", "Organisations", "System Health"]) {
    await expect(nav.getByRole("button", { name: label, exact: true })).toHaveCount(0);
    await expect(page.getByRole("link", { name: label, exact: true })).toHaveCount(0);
  }

  // Projects: their project, no Create/Edit/Delete, no members panel.
  await expect(page.getByRole("main").getByRole("heading", { name: "Projects", exact: true })).toBeVisible();
  const projects = page.getByRole("table", { name: "Projects" });
  await expect(projects.getByRole("row").filter({ hasText: "Storefront VAPT" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create Project" })).toHaveCount(0);
  await expect(projects.getByRole("button", { name: /^(Edit|Delete) / })).toHaveCount(0);

  await projects.getByRole("row").filter({ hasText: "Storefront VAPT" }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByText("ACME-VAPT-01")).toBeVisible();
  await expect(drawer.getByRole("list", { name: "Project assets" })).toContainText("Storefront");
  for (const name of ["Edit", "Delete", "Register asset", "Record authorization"]) {
    await expect(drawer.getByRole("button", { name, exact: true })).toHaveCount(0);
  }
  await expect(drawer.getByText(/Project team/)).toHaveCount(0);
  await drawer.getByRole("button", { name: "Set as current project" }).click();
  await expect(page.getByText("“Storefront VAPT” is now the current project.")).toBeVisible();
  await drawer.getByRole("button", { name: /close/i }).first().click();

  // Assets: list visible, no Add/Edit/Delete/Upload.
  await go(page, "#/assets");
  const assets = page.getByRole("table").filter({ hasText: "https://shop.acme.test" });
  await expect(assets).toBeVisible();
  await expect(page.getByRole("button", { name: /register asset/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^(Edit|Delete) Storefront$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /upload/i })).toHaveCount(0);
  await expect(badge).toBeVisible();

  // Scan history: list visible, no Queue; a queued job of their own has no Cancel/Rerun.
  await go(page, "#/scan-history");
  const jobs = page.getByRole("table", { name: "Scan jobs" });
  await expect(jobs.getByRole("row").filter({ hasText: "Storefront" })).toBeVisible();
  await expect(page.getByRole("button", { name: /queue/i })).toHaveCount(0);
  await jobs.getByRole("row").filter({ hasText: "Storefront" }).click();
  const jobDrawer = page.getByRole("dialog");
  await expect(jobDrawer).toContainText("Queued");
  await expect(jobDrawer.getByRole("button", { name: "Cancel job" })).toHaveCount(0);
  await expect(jobDrawer.getByRole("button", { name: /rerun/i })).toHaveCount(0);
  await jobDrawer.getByRole("button", { name: /close/i }).first().click();

  // Findings: detail readable; no bulk checkboxes, no status form, no comment box.
  await go(page, "#/vulnerabilities");
  const findingRow = page.getByRole("row").filter({ hasText: "Missing Content-Security-Policy header" });
  await expect(findingRow).toBeVisible();
  await expect(page.getByRole("table").getByRole("checkbox")).toHaveCount(0);
  await findingRow.click();
  await expect(page.getByText("The response does not set a Content-Security-Policy header.")).toBeVisible();
  await expect(page.getByText("Confirmed on the checkout page.")).toBeVisible();
  await expect(page.getByText("Viewers can read findings; analysts and admins change their status.")).toBeVisible();
  await expect(page.getByText("Viewers can read comments; analysts and admins add them.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Change status" })).toHaveCount(0);         // status form
  await expect(page.getByRole("combobox", { name: "New status" })).toHaveCount(0);
  await expect(page.getByRole("textbox", { name: "Reason" })).toHaveCount(0);                  // status form reason
  await expect(page.getByRole("textbox", { name: "Add a comment" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add comment" })).toHaveCount(0);

  // Reports: history and download visible, no Generate/Preview.
  await go(page, "#/reports");
  await expect(page.getByText("RPT-2026-0001")).toBeVisible();
  await expect(page.getByRole("button", { name: /download/i }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: /generate/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Review scope" })).toHaveCount(0);
  await expect(page.getByText(/Generating reports is available to Security Analysts and Organisation Admins/)).toBeVisible();

  expectNoWrites(api);
  expectNoUnexpected(api);
});

test("viewer cannot open organisation or platform pages", async ({ page }) => {
  const api = await signInAsViewer(page, "#/organization-users");
  await expect(page.getByText("Not available for your role")).toBeVisible();
  await expect(page.getByText(/not available to the Viewer role/)).toBeVisible();
  for (const hash of ["#/organization-profile", "#/audit-activity", "#/platform-overview", "#/platform-organizations", "#/system-health"]) {
    await go(page, hash);
    await expect(page.getByText("Not available for your role")).toBeVisible();
  }
  expect(api.calls.filter((c) => /\/(organization|platform)\//.test(c.path))).toEqual([]);
  expectNoUnexpected(api);
});

test("a project the viewer is not a member of shows a not-found state", async ({ page }) => {
  const api = await signInAsViewer(page, `#/projects/${OTHER_PROJECT_ID}`);
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByText("Not found", { exact: true })).toBeVisible();
  await expect(drawer.getByText(/belongs to a project you are not a member of/)).toBeVisible();
  await expect(drawer.getByText("Something went wrong")).toHaveCount(0);
  expect(api.calls.some((c) => c.path === `/api/v1/projects/${OTHER_PROJECT_ID}`)).toBe(true);
  expectNoWrites(api);
  expectNoUnexpected(api);
});
