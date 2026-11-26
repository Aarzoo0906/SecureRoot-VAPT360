/**
 * User → project overview against a mocked API (e2e/fixtures.ts): the
 * Organisation Admin's Details drawer on Team Members, the Super
 * Admin's user drawer on Platform → Organisations, and an analyst who never
 * reaches the overview. Every unplanned API call is asserted empty.
 */
import { expect, test, type Page } from "@playwright/test";
import { SUPER_ADMIN, fakeAccessToken, health, mockApi, type MockApi } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];

const ACME = "aaaaaaaa-0000-4000-8000-000000000001";
const BETA = "bbbbbbbb-0000-4000-8000-000000000002";
const STAMP = "2026-11-20T10:00:00Z";

const ORG_ADMIN = {
  id: "00000000-0000-4000-8000-0000000000bb", email: "asha@acme.test", full_name: "Asha Admin", role: "admin",
  is_active: true, organization_id: ACME, created_at: STAMP,
  last_login_at: STAMP, invited_by_name: null, invited_by_email: null, invited_at: null, project_count: null,
};
const TEAM_FIELDS = { last_login_at: null, invited_by_name: "Asha Admin", invited_by_email: "asha@acme.test", invited_at: STAMP };
const ANALYST = {
  id: "11111111-0000-4000-8000-000000000001", email: "ana@acme.test", full_name: "Ana Analyst", role: "analyst",
  is_active: true, organization_id: ACME, created_at: STAMP,
};
const NEWBIE = {
  id: "11111111-0000-4000-8000-000000000002", email: "nia@acme.test", full_name: "Nia Viewer", role: "viewer",
  is_active: true, organization_id: ACME, created_at: STAMP,
};
const BROKEN = {
  id: "11111111-0000-4000-8000-000000000003", email: "err@acme.test", full_name: "Eve Error", role: "analyst",
  is_active: true, organization_id: ACME, created_at: STAMP,
};

const assignment = (over: Record<string, unknown>) => ({
  project_id: "pppppppp-0000-4000-8000-000000000001", project_name: "Web App Pentest", project_code: "WEB-01",
  project_status: "active", organization_id: ACME, organization_name: "Acme Security", project_role: "analyst",
  effective_role: "analyst", origin: "manual", assigned_at: STAMP, ...over,
});

const access = (u: typeof ANALYST, over: Record<string, unknown> = {}) => ({
  user_id: u.id, email: u.email, full_name: u.full_name, account_role: u.role, is_active: u.is_active,
  organization_id: ACME, organization_name: "Acme Security", organization_wide_access: false,
  organization_project_count: 5, assignments: [], ...over,
});

const ANALYST_ACCESS = access(ANALYST, {
  assignments: [
    assignment({}),
    assignment({ project_id: "pppppppp-0000-4000-8000-000000000002", project_name: "Mobile Banking", project_code: "MOB-02",
                 project_status: "on_hold", project_role: "analyst", effective_role: "viewer", origin: "backfill" }),
  ],
});

const signedOut: Handlers = {
  ...health,
  "POST /api/v1/auth/refresh": () => ({ status: 401, json: { detail: "No session" } }),
  "GET /api/v1/auth/registration": () => ({ json: { enabled: false } }),
  "POST /api/v1/auth/login": () => ({ json: { access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 } }),
};

const tenantShell = (me: object): Handlers => ({
  "GET /api/v1/auth/me": () => ({ json: me }),
  "GET /api/v1/clients": () => ({ json: [] }),
  "GET /api/v1/notifications/count": () => ({ json: { unread: 0 } }),
  "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
});

async function signIn(page: Page, email: string) {
  await page.getByLabel(/e-?mail/i).fill(email);
  await page.locator("#login-password").fill("not-a-real-password");
  await page.getByRole("button", { name: "Sign in" }).click();
}

const expectNoUnexpected = (api: MockApi) => expect(api.unexpected, `unmocked: ${api.unexpected.join(", ")}`).toEqual([]);
const projectsPath = (id: string) => `/api/v1/organization/users/${id}/projects`;
const activityPath = (id: string) => `/api/v1/organization/users/${id}/activity`;
/** The Team Members list shape for an analyst/viewer fixture. */
const listed = (u: typeof ANALYST, projectCount: number) => ({ ...u, ...TEAM_FIELDS, project_count: projectCount });

// ---------------------------------------------------------------- Organisation Admin

async function openOrgUsers(page: Page) {
  // Fails until the test flips it (dev StrictMode may fire the first load twice, so no call counting).
  const broken = { failing: true };
  const api = await mockApi(page, {
    ...signedOut,
    ...tenantShell(ORG_ADMIN),
    "GET /api/v1/organization/users": () => ({ json: [ORG_ADMIN, listed(ANALYST, 2), listed(NEWBIE, 0), listed(BROKEN, 1)] }),
    "GET /api/v1/organization/invitations": () => ({ json: [] }),
    // Recent activity in the details drawer: one event for the analyst, none for the others.
    [`GET ${activityPath(ORG_ADMIN.id)}`]: () => ({ json: [] }),
    [`GET ${activityPath(ANALYST.id)}`]: () => ({
      json: [{ occurred_at: STAMP, event_type: "user.role_changed", detail: "Role changed to Security Analyst", actor_name: "Asha Admin" }],
    }),
    [`GET ${activityPath(NEWBIE.id)}`]: () => ({ json: [] }),
    [`GET ${activityPath(BROKEN.id)}`]: () => ({ json: [] }),
    [`GET ${projectsPath(ORG_ADMIN.id)}`]: () => ({
      json: access(ORG_ADMIN, { account_role: "admin", organization_wide_access: true, organization_project_count: 5,
                                // Even if the server sent memberships, organisation-wide access is never listed as such.
                                assignments: [assignment({ project_name: "Should Not Show" })] }),
    }),
    [`GET ${projectsPath(ANALYST.id)}`]: () => ({ json: ANALYST_ACCESS }),
    [`GET ${projectsPath(NEWBIE.id)}`]: () => ({ json: access(NEWBIE) }),
    [`GET ${projectsPath(BROKEN.id)}`]: () => {
      return broken.failing
        ? { status: 500, json: { detail: "Internal Server Error" } }
        : { json: access(BROKEN, { assignments: [assignment({})] }) };
    },
  });
  await page.goto("/#/organization-users");
  await signIn(page, ORG_ADMIN.email);
  await expect(page.getByRole("heading", { name: "Team Members" })).toBeVisible();
  return { api, broken };
}

test("organisation admin sees a user's project assignments, org-wide access, the empty state and a retryable error", async ({ page }) => {
  const { api, broken } = await openOrgUsers(page);
  const users = page.getByRole("table", { name: "Team members" });

  // The list shows project access without opening anything.
  await expect(users.getByRole("row").filter({ hasText: ORG_ADMIN.email })).toContainText("All projects");
  await expect(users.getByRole("row").filter({ hasText: ANALYST.email })).toContainText("2 projects");
  await expect(users.getByRole("row").filter({ hasText: NEWBIE.email })).toContainText("No projects");

  // No overview call until Details is opened.
  expect(api.calls.some((c) => c.path.endsWith("/projects"))).toBe(false);

  // Analyst with two assignments, one limited by the account role.
  await users.getByRole("button", { name: `Details for ${ANALYST.email}` }).click();
  let drawer = page.getByRole("dialog", { name: ANALYST.full_name });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("term").filter({ hasText: "Role" })).toBeVisible();
  await expect(drawer).toContainText("Can work on assigned security projects.");
  await expect(drawer.getByRole("heading", { name: "Project access" })).toBeVisible();
  await expect(drawer.getByText("Assigned to 2 projects")).toBeVisible();
  const rows = drawer.getByRole("table", { name: "Project assignments" }).getByRole("row");
  const web = rows.filter({ hasText: "Web App Pentest" });
  const mobile = rows.filter({ hasText: "Mobile Banking" });
  await expect(web).toContainText("WEB-01");
  await expect(web).toContainText("Active");
  await expect(web).toContainText("Security Analyst");
  await expect(web).not.toContainText("limited by account role");
  await expect(mobile).toContainText("MOB-02");
  await expect(mobile).toContainText("On hold");
  await expect(mobile).toContainText("Security Analyst");
  await expect(mobile).toContainText("Viewer");
  await expect(mobile).toContainText("limited by their role");
  // Client-facing wording only: no origin column, no internal terms.
  const assignments = drawer.getByRole("table", { name: "Project assignments" });
  await expect(assignments.getByRole("columnheader", { name: "Access level" })).toBeVisible();
  await expect(assignments.getByRole("columnheader", { name: "Origin" })).toHaveCount(0);
  for (const hidden of ["Effective role", "Migrated", "backfill", "limited by account role"]) {
    await expect(drawer.getByText(hidden)).toHaveCount(0);
  }
  // Recent activity: detail, actor and time.
  await expect(drawer.getByRole("list", { name: "Recent activity" })).toContainText("Role changed to Security Analyst");
  await expect(drawer.getByRole("list", { name: "Recent activity" })).toContainText("Asha Admin");
  expect(api.calls.some((c) => c.method === "GET" && c.path === projectsPath(ANALYST.id))).toBe(true);
  await drawer.getByRole("button", { name: "Close" }).first().click();
  await expect(drawer).toBeHidden();

  // Organisation Admin: organisation-level notice with the count, no assignment rows.
  await users.getByRole("button", { name: `Details for ${ORG_ADMIN.email}` }).click();
  drawer = page.getByRole("dialog", { name: ORG_ADMIN.full_name });
  const notice = drawer.getByRole("note", { name: "Organisation-level access" });
  await expect(notice).toContainText("All 5 projects in Acme Security through the Organisation Admin role");
  await expect(notice).toContainText("Organisation Admins can access every project");
  await expect(drawer.getByRole("table", { name: "Project assignments" })).toHaveCount(0);
  await expect(drawer.getByText("Should Not Show")).toHaveCount(0);
  await drawer.getByRole("button", { name: "Close" }).first().click();

  // Viewer without memberships.
  await users.getByRole("button", { name: `Details for ${NEWBIE.email}` }).click();
  drawer = page.getByRole("dialog", { name: NEWBIE.full_name });
  await expect(drawer.getByText("No project assignments.", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("table", { name: "Project assignments" })).toHaveCount(0);
  await expect(drawer.getByText("No recent activity.", { exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Close" }).first().click();

  // A 500 shows an error state with Retry; Retry loads the data.
  await users.getByRole("button", { name: `Details for ${BROKEN.email}` }).click();
  drawer = page.getByRole("dialog", { name: BROKEN.full_name });
  await expect(drawer.getByText("Project access could not be loaded")).toBeVisible();
  await expect(drawer.getByRole("table", { name: "Project assignments" })).toHaveCount(0);
  const before = api.calls.filter((c) => c.path === projectsPath(BROKEN.id)).length;
  broken.failing = false;
  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(drawer.getByText("Assigned to 1 project")).toBeVisible();
  expect(api.calls.filter((c) => c.path === projectsPath(BROKEN.id)).length).toBeGreaterThan(before);
  expectNoUnexpected(api);
});

// ---------------------------------------------------------------- Super Admin

// Platform response (migration d5f7a9c1e3b2): no project names or codes. The
// second row still carries them, as the pre-refinement API did: the UI must
// not show them in platform scope either.
const P1 = "9a000000-0000-4000-8000-000000000001";
const P2 = "9b000000-0000-4000-8000-000000000002";
const PLATFORM_ACCESS = access(ANALYST, {
  assignments: [
    assignment({ project_id: P1, project_name: null, project_code: null }),
    assignment({ project_id: P2, project_name: "Mobile Banking", project_code: "MOB-02", project_status: "on_hold",
                 project_role: "analyst", effective_role: "viewer", origin: "backfill" }),
  ],
});

test("super admin sees a user's project access with organisation names but no project names or codes", async ({ page }) => {
  const stats = { users: 1, active_users: 1, clients: 1, projects: 2, scan_jobs: 0, open_findings: 0 };
  const PU = {
    id: ANALYST.id, email: ANALYST.email, full_name: ANALYST.full_name, role: "analyst", is_active: true, organization_id: ACME,
    created_at: STAMP, updated_at: STAMP, organization_name: "Acme Security", organization_slug: "acme", organization_status: "active",
    manageable: false, last_active_admin: false,
  };
  const api = await mockApi(page, {
    ...signedOut,
    "GET /api/v1/auth/me": () => ({ json: SUPER_ADMIN }),
    "GET /api/v1/platform/overview": () => ({
      json: { organizations: 2, active_organizations: 2, suspended_organizations: 0, users: 1, projects: 2,
              scan_jobs: 0, open_findings: 0, worker_status: "healthy", healthy_workers: 1 },
    }),
    "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
    "GET /api/v1/platform/organizations": () => ({
      json: [
        { id: ACME, name: "Acme Security", slug: "acme", status: "active", contact_email: null, created_at: STAMP, updated_at: STAMP, stats },
        { id: BETA, name: "Beta Labs", slug: "beta", status: "active", contact_email: null, created_at: STAMP, updated_at: STAMP, stats },
      ],
    }),
    "GET /api/v1/platform/invitations": () => ({ json: [] }),
    "GET /api/v1/platform/users": () => ({ json: [PU] }),
    [`GET /api/v1/platform/users/${PU.id}`]: () => ({
      json: { ...PU, password_changed_at: null, invited_by_email: null, invitation_accepted_at: null },
    }),
    [`GET /api/v1/platform/users/${PU.id}/projects`]: () => ({ json: PLATFORM_ACCESS }),
  });
  await page.goto("/#/login");
  await signIn(page, SUPER_ADMIN.email);
  await expect(page.getByText("Super Admin").first()).toBeVisible();
  await page.getByRole("button", { name: "Organisations", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Organisations" })).toBeVisible();

  await page.getByRole("table", { name: "All organisation users" }).getByRole("button", { name: `Details for ${PU.email}` }).click();
  const drawer = page.getByRole("dialog", { name: PU.full_name });
  await expect(drawer.getByRole("heading", { name: "Project access" })).toBeVisible();
  const table = drawer.getByRole("table", { name: "Project assignments" });
  await expect(table.getByRole("columnheader", { name: "Organisation" })).toBeVisible();
  await expect(drawer.getByText("Project names and codes are tenant data and are not shown at platform level.")).toBeVisible();
  const first = table.getByRole("row").filter({ hasText: "Project ID 9a000000" });
  const second = table.getByRole("row").filter({ hasText: "Project ID 9b000000" });
  await expect(first).toContainText("Acme Security");
  await expect(first).toContainText(P1);                       // full UUID beneath the label
  await expect(second).toContainText("Acme Security");
  await expect(second).toContainText(P2);
  await expect(second).toContainText("On hold");
  await expect(second).toContainText("limited by account role");
  for (const hidden of ["Mobile Banking", "MOB-02", "Web App Pentest", "WEB-01"]) {
    await expect(drawer.getByText(hidden)).toHaveCount(0);
  }
  expect(api.calls.some((c) => c.method === "GET" && c.path === `/api/v1/platform/users/${PU.id}/projects`)).toBe(true);
  expectNoUnexpected(api);
});

// ---------------------------------------------------------------- Analyst

test("an analyst cannot open the organisation users page and no project overview is requested", async ({ page }) => {
  const api = await mockApi(page, { ...signedOut, ...tenantShell(ANALYST) });
  await page.goto("/#/organization-users");
  await signIn(page, ANALYST.email);
  await expect(page.getByText("Not available for your role")).toBeVisible();
  await expect(page.getByRole("button", { name: /Details for/ })).toHaveCount(0);
  expect(api.calls.some((c) => c.path.endsWith("/projects"))).toBe(false);
  expect(api.calls.some((c) => c.path.startsWith("/api/v1/organization/users"))).toBe(false);
  expectNoUnexpected(api);
});
