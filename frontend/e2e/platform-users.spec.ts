/**
 * Super Admin user management on Platform → Organisations, against a mocked
 * API (e2e/fixtures.ts). Every unplanned API call is recorded and asserted
 * empty, so a stray endpoint fails the test.
 */
import { expect, test, type Page } from "@playwright/test";
import { SUPER_ADMIN, fakeAccessToken, health, mockApi, type MockApi } from "./fixtures";

const ACME = "aaaaaaaa-0000-4000-8000-000000000001";
const BETA = "bbbbbbbb-0000-4000-8000-000000000002";
const STAMP = "2026-11-20T10:00:00Z";

/** The 14 UTC days GET /platform/overview reports, oldest first (2026-11-26 fields). */
const last14Days = (events: number[] = []) => Array.from({ length: 14 }, (_, i) => ({
  day: new Date(Date.now() - (13 - i) * 86_400_000).toISOString().slice(0, 10),
  events: events[i] ?? 0, organizations_created: 0,
}));

const stats = { users: 3, active_users: 3, clients: 1, projects: 2, scan_jobs: 4, open_findings: 5 };
const ORGS = [
  { id: ACME, name: "Acme Security", slug: "acme", status: "active", contact_email: null, created_at: STAMP, updated_at: STAMP, stats },
  { id: BETA, name: "Beta Labs", slug: "beta", status: "active", contact_email: null, created_at: STAMP, updated_at: STAMP, stats: { ...stats, users: 1, active_users: 1 } },
];

type User = Record<string, unknown> & { id: string; email: string; organization_id: string; is_active: boolean };
const user = (id: string, over: Partial<User>): User => ({
  id, email: `${id}@example.test`, full_name: id, role: "analyst", is_active: true, organization_id: ACME,
  created_at: STAMP, updated_at: STAMP, organization_name: "Acme Security", organization_slug: "acme", organization_status: "active",
  manageable: false, last_active_admin: false, ...over,
});

const ASHA = "11111111-0000-4000-8000-000000000001";
const OMAR = "11111111-0000-4000-8000-000000000002";
const ANA = "11111111-0000-4000-8000-000000000003";
const BO = "22222222-0000-4000-8000-000000000001";

function seedUsers(): User[] {
  return [
    user(ASHA, { email: "asha@acme.test", full_name: "Asha Admin", role: "admin", manageable: true }),
    user(OMAR, { email: "omar@acme.test", full_name: "Omar Admin", role: "admin", manageable: true }),
    user(ANA, { email: "ana@acme.test", full_name: "Ana Analyst", role: "analyst" }),
    user(BO, { email: "bo@beta.test", full_name: "Bo Admin", role: "admin", manageable: true, last_active_admin: true,
               organization_id: BETA, organization_name: "Beta Labs", organization_slug: "beta" }),
  ];
}

async function signInToOrganisations(page: Page, opts: { patchStatus?: (id: string) => { status: number; json: unknown } | null } = {}) {
  const users = seedUsers();
  const handlers: Parameters<typeof mockApi>[1] = {
    ...health,
    "POST /api/v1/auth/refresh": () => ({ status: 401, json: { detail: "No session" } }),
    "GET /api/v1/auth/registration": () => ({ json: { enabled: false } }),
    "POST /api/v1/auth/login": () => ({ json: { access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 } }),
    "GET /api/v1/auth/me": () => ({ json: SUPER_ADMIN }),
    "GET /api/v1/platform/overview": () => ({
      json: { organizations: 2, active_organizations: 2, suspended_organizations: 0, users: 4, projects: 4,
              scan_jobs: 8, open_findings: 10, worker_status: "healthy", healthy_workers: 1,
              active_users: 4, pending_invitations: 0,
              recent_organizations: ORGS.map((o) => ({ id: o.id, name: o.name, slug: o.slug, status: o.status, created_at: o.created_at, users: o.stats.users })),
              recent_activity: [], daily_activity: last14Days(),
              users_by_organization: ORGS.map((o) => ({ name: o.name, users: o.stats.users, active_users: o.stats.active_users })) },
    }),
    "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
    "GET /api/v1/platform/organizations": () => ({ json: ORGS }),
    // The page also lists Organisation Admin invitations (e2e/invitations.spec.ts covers them).
    "GET /api/v1/platform/invitations": () => ({ json: [] }),
    "GET /api/v1/platform/users": (route) => {
      const url = new URL(route.request().url());
      const org = url.searchParams.get("organization_id");
      return { json: users.filter((u) => !org || u.organization_id === org) };
    },
  };
  for (const u of users) {
    handlers[`GET /api/v1/platform/users/${u.id}`] = () => ({
      json: { ...users.find((x) => x.id === u.id), password_changed_at: "2026-11-21T09:00:00Z",
              invited_by_email: SUPER_ADMIN.email, invitation_accepted_at: "2026-11-20T11:00:00Z" },
    });
    // The detail drawer also shows the user's project access (e2e/user-projects.spec.ts covers it).
    handlers[`GET /api/v1/platform/users/${u.id}/projects`] = () => ({
      json: { user_id: u.id, email: u.email, full_name: u.full_name, account_role: u.role, is_active: u.is_active,
              organization_id: u.organization_id, organization_name: u.organization_name, organization_wide_access: u.role === "admin",
              organization_project_count: 2, assignments: [] },
    });
    handlers[`PATCH /api/v1/platform/users/${u.id}`] = (_route, body) => {
      const override = opts.patchStatus?.(u.id);
      if (override) return override;
      const target = users.find((x) => x.id === u.id)!;
      target.is_active = (body as { is_active: boolean }).is_active;
      return { json: target };
    };
  }
  const api = await mockApi(page, handlers);
  await page.goto("/#/login");
  await page.getByLabel(/e-?mail/i).fill(SUPER_ADMIN.email);
  await page.locator("#login-password").fill("not-a-real-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Super Admin").first()).toBeVisible();
  await page.getByRole("button", { name: "Organisations", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Organisations" })).toBeVisible();
  return api;
}

const expectNoUnexpected = (api: MockApi) => expect(api.unexpected, `unmocked: ${api.unexpected.join(", ")}`).toEqual([]);

test("super admin lists users across organisations, opens details and deactivates an Organisation Admin", async ({ page }) => {
  const api = await signInToOrganisations(page);
  const table = page.getByRole("table", { name: "All organisation users" });
  const row = (email: string) => table.getByRole("row").filter({ hasText: email });

  // Organisation names come from GET /platform/users.
  await expect(row("asha@acme.test")).toContainText("Acme Security");
  await expect(row("bo@beta.test")).toContainText("Beta Labs");
  expect(api.calls.some((c) => c.method === "GET" && c.path === "/api/v1/platform/users")).toBe(true);

  // Organisation Admin is distinguishable; the analyst row has no status action.
  await expect(row("asha@acme.test")).toContainText("Organisation Admin");
  await expect(row("ana@acme.test")).toContainText("Security Analyst");
  await expect(row("ana@acme.test").getByRole("button", { name: /deactivate/i })).toHaveCount(0);
  await expect(row("ana@acme.test").getByRole("button", { name: /^activate/i })).toHaveCount(0);
  await expect(row("ana@acme.test").getByRole("button", { name: /details/i })).toBeVisible();

  // The last active admin of an active organisation cannot be deactivated.
  await expect(row("bo@beta.test").getByRole("button", { name: /deactivate/i })).toBeDisabled();
  await expect(row("bo@beta.test")).toContainText("Last active admin");

  // Details.
  await row("asha@acme.test").getByRole("button", { name: /details/i }).click();
  const drawer = page.getByRole("dialog", { name: "Asha Admin" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("Invited by")).toBeVisible();
  await expect(drawer.getByText(SUPER_ADMIN.email)).toBeVisible();
  await expect(drawer.getByText("Password changed")).toBeVisible();
  await expect(drawer.getByText("Invitation accepted")).toBeVisible();

  // Deactivate through the confirmation.
  await drawer.getByRole("button", { name: "Deactivate asha@acme.test" }).click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm).toContainText("lose access immediately");
  await expect(confirm).toContainText("sessions end");
  await confirm.getByRole("button", { name: "Deactivate" }).click();

  await expect(page.getByText("Organisation Admin deactivated")).toBeVisible();
  const patch = api.calls.find((c) => c.method === "PATCH" && c.path === `/api/v1/platform/users/${ASHA}`);
  expect(patch?.body).toEqual({ is_active: false });
  await expect(drawer).toContainText("Inactive");
  await drawer.getByRole("button", { name: "Close" }).first().click();
  await expect(row("asha@acme.test")).toContainText("Inactive");
  await expect(row("asha@acme.test").getByRole("button", { name: "Activate asha@acme.test" })).toBeVisible();
  expectNoUnexpected(api);
});

test("a 409 from the API (last active admin) shows an error toast and leaves the status unchanged", async ({ page }) => {
  const api = await signInToOrganisations(page, {
    patchStatus: (id) => (id === OMAR ? { status: 409, json: { detail: "Cannot deactivate the last active Organisation Admin of an active organisation" } } : null),
  });

  // Per-organisation drawer, now backed by GET /platform/users?organization_id=…
  await page.getByRole("button", { name: "Users of Acme Security" }).click();
  const drawer = page.getByRole("dialog", { name: "Users of Acme Security" });
  const row = drawer.getByRole("row").filter({ hasText: "omar@acme.test" });
  await expect(row).toContainText("Organisation Admin");
  await expect(drawer.getByRole("row").filter({ hasText: "ana@acme.test" }).getByRole("button", { name: /deactivate/i })).toHaveCount(0);
  await expect(drawer.getByRole("row").filter({ hasText: "bo@beta.test" })).toHaveCount(0);

  await row.getByRole("button", { name: "Deactivate omar@acme.test" }).click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm).toContainText("lose access immediately");
  await confirm.getByRole("button", { name: "Deactivate" }).click();

  await expect(page.getByText("Status not changed")).toBeVisible();
  await expect(page.getByText("Cannot deactivate the last active Organisation Admin of an active organisation")).toBeVisible();
  const patch = api.calls.find((c) => c.method === "PATCH" && c.path === `/api/v1/platform/users/${OMAR}`);
  expect(patch?.body).toEqual({ is_active: false });
  await expect(row).toContainText("Active");
  await expect(row).not.toContainText("Inactive");
  expectNoUnexpected(api);
});
