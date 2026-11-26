/**
 * Invitation management (resend / revoke) against a mocked API
 * (e2e/fixtures.ts): Organisation Admin on Team Members, Super Admin on
 * Platform → Organisations. The mocks are stateful (a resend reopens the row,
 * a revoke closes it), and every unplanned API call is asserted empty.
 */
import { expect, test, type Page } from "@playwright/test";
import { SUPER_ADMIN, fakeAccessToken, health, mockApi, type MockApi } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];
type Inv = {
  id: string; organization_id: string; email: string; role: string; created_at: string; expires_at: string;
  accepted_at: string | null; revoked_at: string | null; status: string;
  organization_name?: string; organization_slug?: string; invited_by_email?: string | null;
  full_name?: string | null; invited_by_name?: string | null;
  project_access?: { project_id: string; project_name: string; role: string }[];
};

const ACME = "aaaaaaaa-0000-4000-8000-000000000001";
const BETA = "bbbbbbbb-0000-4000-8000-000000000002";
const DAY = 24 * 60 * 60 * 1000;
const iso = (offsetMs: number) => new Date(Date.now() + offsetMs).toISOString();

const ORG_ADMIN = {
  id: "00000000-0000-4000-8000-0000000000bb", email: "asha@acme.test", full_name: "Asha Admin", role: "admin",
  is_active: true, organization_id: ACME, created_at: "2026-11-20T00:00:00Z",
  last_login_at: "2026-11-25T09:00:00Z", invited_by_name: null, invited_by_email: null, invited_at: null, project_count: null,
};

/** The person who accepted the ACCEPTED invitation: shown as an account row, not as an invitation. */
const JOINED = {
  id: "00000000-0000-4000-8000-0000000000cc", email: "joined@acme.test", full_name: "Jo Joined", role: "analyst",
  is_active: true, organization_id: ACME, created_at: "2026-11-21T00:00:00Z",
  last_login_at: null, invited_by_name: "Asha Admin", invited_by_email: "asha@acme.test", invited_at: "2026-11-20T00:00:00Z", project_count: 0,
};

const PENDING = "11111111-0000-4000-8000-000000000001";
const EXPIRED = "11111111-0000-4000-8000-000000000002";
const ACCEPTED = "11111111-0000-4000-8000-000000000003";

function seedInvitations(): Inv[] {
  const base = { organization_id: ACME, accepted_at: null, revoked_at: null, full_name: null,
                 invited_by_name: "Asha Admin", invited_by_email: "asha@acme.test", project_access: [] };
  return [
    { ...base, id: PENDING, email: "pending@acme.test", role: "analyst", created_at: iso(-1 * DAY), expires_at: iso(2 * DAY), status: "open" },
    { ...base, id: EXPIRED, email: "late@acme.test", role: "viewer", created_at: iso(-5 * DAY), expires_at: iso(-2 * DAY), status: "expired" },
    { ...base, id: ACCEPTED, email: "joined@acme.test", role: "analyst", created_at: iso(-6 * DAY), expires_at: iso(-3 * DAY),
      accepted_at: iso(-5 * DAY), status: "accepted" },
  ];
}

/** The InvitationResponse shape: platform-only fields stripped, as the resend/revoke routes return it. */
function bare(row: Inv) {
  const invitation: Partial<Inv> = { ...row };
  delete invitation.organization_name;
  delete invitation.organization_slug;
  return invitation;
}

type Override = (id: string) => { status: number; json: unknown } | null;

/** Stateful resend/revoke handlers for one route prefix. */
function invitationHandlers(prefix: string, rows: Inv[], opts: { resend?: Override; devLink?: boolean } = {}): Handlers {
  const handlers: Handlers = {};
  for (const row of rows) {
    handlers[`POST ${prefix}/${row.id}/resend`] = () => {
      const override = opts.resend?.(row.id);
      if (override) return override;
      Object.assign(row, { status: "open", expires_at: iso(3 * DAY) });
      const invitation = bare(row);
      return { json: { invitation, emailed: !opts.devLink,
                       dev_invite_url: opts.devLink ? "http://127.0.0.1:4173/#/accept-invitation?token=dev-resent-token" : null } };
    };
    handlers[`POST ${prefix}/${row.id}/revoke`] = () => {
      Object.assign(row, { status: "revoked", revoked_at: iso(0) });
      const invitation = bare(row);
      return { json: invitation };
    };
  }
  return handlers;
}

const signedOut: Handlers = {
  ...health,
  "POST /api/v1/auth/refresh": () => ({ status: 401, json: { detail: "No session" } }),
  "GET /api/v1/auth/registration": () => ({ json: { enabled: false } }),
  "POST /api/v1/auth/login": () => ({ json: { access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 } }),
};

async function signIn(page: Page, email: string) {
  await page.getByLabel(/e-?mail/i).fill(email);
  await page.locator("#login-password").fill("not-a-real-password");
  await page.getByRole("button", { name: "Sign in" }).click();
}

/** What the tenant shell (project switcher, top bar) loads for an Organisation Admin. */
const tenantShell: Handlers = {
  "GET /api/v1/auth/me": () => ({ json: ORG_ADMIN }),
  "GET /api/v1/clients": () => ({ json: [] }),
  "GET /api/v1/notifications/count": () => ({ json: { unread: 0 } }),
  "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
};

const expectNoUnexpected = (api: MockApi) => expect(api.unexpected, `unmocked: ${api.unexpected.join(", ")}`).toEqual([]);

// ---------------------------------------------------------------- Organisation Admin

async function openOrgInvitations(page: Page, opts: { resend?: Override; devLink?: boolean } = {}) {
  const rows = seedInvitations();
  const api = await mockApi(page, {
    ...signedOut,
    ...tenantShell,
    "GET /api/v1/organization/users": () => ({ json: [ORG_ADMIN, JOINED] }),
    "GET /api/v1/organization/invitations": () => ({ json: rows }),
    ...invitationHandlers("/api/v1/organization/invitations", rows, opts),
  });
  // Deep link: the sign-in form keeps the hash and opens the page afterwards.
  await page.goto("/#/organization-users");
  await signIn(page, ORG_ADMIN.email);
  await expect(page.getByRole("heading", { name: "Team Members" })).toBeVisible();
  const table = page.getByRole("table", { name: "Team members" });
  return { api, rows, row: (email: string) => table.getByRole("row").filter({ hasText: email }) };
}

test("organisation admin resends an expired invitation and revokes a pending one", async ({ page }) => {
  const { api, row } = await openOrgInvitations(page);

  await expect(row("pending@acme.test")).toContainText("Pending");
  await expect(row("pending@acme.test")).toContainText("Security Analyst");
  await expect(row("pending@acme.test")).toContainText(/expires in 2 days/);
  await expect(row("late@acme.test")).toContainText("Expired");
  await expect(row("late@acme.test")).toContainText(/expired 2 days ago/);

  // Expired invitations can be resent but not revoked.
  await expect(row("late@acme.test").getByRole("button", { name: "Revoke invitation to late@acme.test" })).toHaveCount(0);

  // Accepted: one account row (Active), no invitation row and no invitation actions.
  await expect(row("joined@acme.test")).toHaveCount(1);
  await expect(row("joined@acme.test")).toContainText("Active");
  await expect(row("joined@acme.test")).toContainText("Never");
  await expect(row("joined@acme.test").getByRole("button", { name: /resend/i })).toHaveCount(0);
  await expect(row("joined@acme.test").getByRole("button", { name: /revoke/i })).toHaveCount(0);

  // The signed-in admin cannot change their own role or deactivate themselves.
  await expect(row("asha@acme.test").getByRole("button", { name: `Change role for ${ORG_ADMIN.email}` })).toBeDisabled();
  await expect(row("asha@acme.test").getByRole("button", { name: `Deactivate ${ORG_ADMIN.email}` })).toBeDisabled();

  // Resend the expired invitation.
  await row("late@acme.test").getByRole("button", { name: "Resend invitation to late@acme.test" }).click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm).toContainText("new invitation link");
  await expect(confirm).toContainText("previous link stops working");
  await confirm.getByRole("button", { name: "Resend" }).click();
  await expect(page.getByText("Invitation resent")).toBeVisible();
  expect(api.calls.some((c) => c.method === "POST" && c.path === `/api/v1/organization/invitations/${EXPIRED}/resend`)).toBe(true);
  await expect(row("late@acme.test")).toContainText("Pending");
  await expect(row("late@acme.test")).not.toContainText("Expired");

  // Revoke the pending invitation.
  await row("pending@acme.test").getByRole("button", { name: "Revoke invitation to pending@acme.test" }).click();
  await expect(confirm).toContainText("will stop working");
  await confirm.getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByText("Invitation revoked")).toBeVisible();
  expect(api.calls.some((c) => c.method === "POST" && c.path === `/api/v1/organization/invitations/${PENDING}/revoke`)).toBe(true);
  // Revoked invitations are not listed.
  await expect(row("pending@acme.test")).toHaveCount(0);

  // Each action refreshed the list.
  expect(api.calls.filter((c) => c.method === "GET" && c.path === "/api/v1/organization/invitations").length).toBeGreaterThanOrEqual(3);
  expectNoUnexpected(api);
});

test("a 409 resend shows the server detail and leaves the invitation unchanged", async ({ page }) => {
  const detail = "The email could not be delivered; the action was not completed";
  const { api, row } = await openOrgInvitations(page, { resend: () => ({ status: 409, json: { detail } }) });

  await row("late@acme.test").getByRole("button", { name: "Resend invitation to late@acme.test" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Resend" }).click();
  await expect(page.getByText("Invitation not resent")).toBeVisible();
  await expect(page.getByText(detail)).toBeVisible();
  await expect(page.getByText(/previous link still works/)).toBeVisible();
  await expect(row("late@acme.test")).toContainText("Expired");
  expectNoUnexpected(api);
});

test("a development resend shows the new link to copy manually", async ({ page }) => {
  const { api, row } = await openOrgInvitations(page, { devLink: true });
  await row("pending@acme.test").getByRole("button", { name: "Resend invitation to pending@acme.test" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Resend" }).click();
  const note = page.getByRole("note");
  await expect(note).toContainText("Development only — copy and send manually");
  await expect(note).toContainText("dev-resent-token");
  await expect(note).toContainText("No e-mail was sent");
  await expect(page.getByRole("button", { name: "Copy development link for pending@acme.test" })).toBeVisible();
  await page.getByRole("button", { name: "Dismiss link" }).click();
  await expect(page.getByRole("note")).toHaveCount(0);
  expectNoUnexpected(api);
});

test("organisation admin invites an employee with project access; no e-mail is claimed without delivery", async ({ page }) => {
  const rows = seedInvitations();
  const CLIENT = "cccccccc-0000-4000-8000-000000000001";
  const PROJECT = "dddddddd-0000-4000-8000-000000000001";
  const NEW_ID = "11111111-0000-4000-8000-000000000009";
  const api = await mockApi(page, {
    ...signedOut,
    ...tenantShell,
    "GET /api/v1/clients": () => ({ json: [{ id: CLIENT, name: "Acme Bank" }] }),
    [`GET /api/v1/clients/${CLIENT}/projects`]: () => ({
      json: [{ id: PROJECT, client_id: CLIENT, name: "Web App Pentest", code: "WEB-01", status: "active" }],
    }),
    "GET /api/v1/organization/users": () => ({ json: [ORG_ADMIN, JOINED] }),
    "GET /api/v1/organization/invitations": () => ({ json: rows }),
    "POST /api/v1/organization/invitations": () => {
      const invitation: Inv = {
        id: NEW_ID, organization_id: ACME, email: "nia@acme.test", role: "analyst", created_at: iso(0), expires_at: iso(3 * DAY),
        accepted_at: null, revoked_at: null, status: "open", full_name: "Nia New", invited_by_name: "Asha Admin",
        invited_by_email: ORG_ADMIN.email, project_access: [{ project_id: PROJECT, project_name: "Web App Pentest", role: "viewer" }],
      };
      rows.unshift(invitation);
      return { status: 201, json: { invitation, emailed: false, dev_invite_url: "http://127.0.0.1:4173/#/accept-invitation?token=dev-new-token" } };
    },
  });
  await page.goto("/#/organization-users");
  await signIn(page, ORG_ADMIN.email);
  await page.getByRole("button", { name: "Invite Employee" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Invite Employee" });
  await expect(drawer.getByLabel("Role")).toHaveValue("analyst");
  await expect(drawer).toContainText("Access starts when the employee accepts the invitation.");

  // Organisation Admin: no project picker, and the acknowledgement is required.
  await drawer.getByLabel("Role").selectOption("admin");
  await expect(drawer).toContainText("Organisation Admins can access every project.");
  await expect(drawer.getByRole("checkbox", { name: /manage the organisation and its employees/ })).not.toBeChecked();
  await drawer.getByLabel("Role").selectOption("analyst");

  await drawer.getByLabel("Employee name").fill("Nia New");
  await drawer.getByLabel(/e-?mail/i).fill("nia@acme.test");
  await drawer.getByRole("checkbox", { name: /Web App Pentest/ }).check();
  await drawer.getByLabel("Access to Web App Pentest").selectOption("viewer");
  await drawer.getByRole("button", { name: "Send invitation" }).click();

  await expect(drawer).toContainText("No e-mail was sent");
  await expect(drawer.getByRole("note")).toContainText("dev-new-token");
  await expect(drawer).not.toContainText("An invitation e-mail was sent");
  const post = api.calls.find((c) => c.method === "POST" && c.path === "/api/v1/organization/invitations");
  expect(post?.body).toEqual({ email: "nia@acme.test", role: "analyst", full_name: "Nia New", project_access: [{ project_id: PROJECT, role: "viewer" }] });
  await drawer.getByRole("button", { name: "Done" }).click();

  const row = page.getByRole("table", { name: "Team members" }).getByRole("row").filter({ hasText: "nia@acme.test" });
  await expect(row).toContainText("Pending");
  await expect(row).toContainText("1 project");
  await expect(row.getByRole("button", { name: "Copy development link for nia@acme.test" })).toBeVisible();
  expectNoUnexpected(api);
});

// ---------------------------------------------------------------- Super Admin

const STAMP = "2026-11-20T10:00:00Z";
const stats = { users: 1, active_users: 1, clients: 0, projects: 0, scan_jobs: 0, open_findings: 0 };
const ORGS = [
  { id: ACME, name: "Acme Security", slug: "acme", status: "active", contact_email: null, created_at: STAMP, updated_at: STAMP, stats },
  { id: BETA, name: "Beta Labs", slug: "beta", status: "active", contact_email: null, created_at: STAMP, updated_at: STAMP, stats },
];

const P_ACME = "22222222-0000-4000-8000-000000000001";
const P_BETA = "22222222-0000-4000-8000-000000000002";

function seedPlatformInvitations(): Inv[] {
  const base = { role: "admin", accepted_at: null, revoked_at: null, invited_by_email: SUPER_ADMIN.email };
  return [
    { ...base, id: P_ACME, organization_id: ACME, organization_name: "Acme Security", organization_slug: "acme",
      email: "boss@acme.test", created_at: iso(-4 * DAY), expires_at: iso(-1 * DAY), status: "expired" },
    { ...base, id: P_BETA, organization_id: BETA, organization_name: "Beta Labs", organization_slug: "beta",
      email: "boss@beta.test", created_at: iso(-1 * DAY), expires_at: iso(2 * DAY), status: "open" },
  ];
}

test("super admin lists Organisation Admin invitations across organisations, resends and revokes", async ({ page }) => {
  const rows = seedPlatformInvitations();
  const api = await mockApi(page, {
    ...signedOut,
    "GET /api/v1/auth/me": () => ({ json: SUPER_ADMIN }),
    "GET /api/v1/platform/overview": () => ({
      json: { organizations: 2, active_organizations: 2, suspended_organizations: 0, users: 2, projects: 0,
              scan_jobs: 0, open_findings: 0, worker_status: "healthy", healthy_workers: 1 },
    }),
    "GET /api/v1/workers/status": () => ({ json: { status: "healthy", workers: [] } }),
    "GET /api/v1/platform/organizations": () => ({ json: ORGS }),
    "GET /api/v1/platform/users": () => ({ json: [] }),
    "GET /api/v1/platform/invitations": (route) => {
      const url = new URL(route.request().url());
      const org = url.searchParams.get("organization_id");
      const status = url.searchParams.get("status");
      return { json: rows.filter((r) => (!org || r.organization_id === org) && (!status || r.status === status)) };
    },
    ...invitationHandlers("/api/v1/platform/invitations", rows),
  });
  await page.goto("/#/login");
  await signIn(page, SUPER_ADMIN.email);
  await expect(page.getByText("Super Admin").first()).toBeVisible();
  await page.getByRole("button", { name: "Organisations", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Organisation Admin invitations" })).toBeVisible();

  const table = page.getByRole("table", { name: "Organisation Admin invitations" });
  const row = (email: string) => table.getByRole("row").filter({ hasText: email });
  await expect(row("boss@acme.test")).toContainText("Acme Security");
  await expect(row("boss@acme.test")).toContainText("Expired");
  await expect(row("boss@acme.test")).toContainText(SUPER_ADMIN.email);
  await expect(row("boss@beta.test")).toContainText("Beta Labs");
  await expect(row("boss@beta.test")).toContainText("Pending");

  // Filters go to the server.
  await page.getByRole("combobox", { name: "Organisation", exact: true }).last().selectOption(BETA);
  await expect(row("boss@acme.test")).toHaveCount(0);
  expect(api.calls.some((c) => c.path === "/api/v1/platform/invitations")).toBe(true);
  await page.getByRole("combobox", { name: "Organisation", exact: true }).last().selectOption("");
  await page.getByLabel("Invitation status").selectOption("expired");
  await expect(row("boss@beta.test")).toHaveCount(0);
  await expect(row("boss@acme.test")).toBeVisible();
  await page.getByLabel("Invitation status").selectOption("");

  // Resend the expired one.
  await row("boss@acme.test").getByRole("button", { name: "Resend invitation to boss@acme.test" }).click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm).toContainText("boss@acme.test (Acme Security)");
  await expect(confirm).toContainText("previous link stops working");
  await confirm.getByRole("button", { name: "Resend" }).click();
  await expect(page.getByText("Invitation resent")).toBeVisible();
  await expect(row("boss@acme.test")).toContainText("Pending");
  await expect(row("boss@acme.test")).toContainText("Acme Security");
  expect(api.calls.some((c) => c.method === "POST" && c.path === `/api/v1/platform/invitations/${P_ACME}/resend`)).toBe(true);

  // Revoke the Beta invitation.
  await row("boss@beta.test").getByRole("button", { name: "Revoke invitation to boss@beta.test" }).click();
  await confirm.getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByText("Invitation revoked")).toBeVisible();
  await expect(row("boss@beta.test")).toContainText("Revoked");
  expect(api.calls.some((c) => c.method === "POST" && c.path === `/api/v1/platform/invitations/${P_BETA}/revoke`)).toBe(true);
  expectNoUnexpected(api);
});

test("an Organisation Admin never sees the platform invitations section", async ({ page }) => {
  const api = await mockApi(page, {
    ...signedOut,
    ...tenantShell,
  });
  await page.goto("/#/platform-organizations");
  await signIn(page, ORG_ADMIN.email);
  await expect(page.getByText("Not available for your role")).toBeVisible();
  await expect(page.getByText("Organisation Admin invitations")).toHaveCount(0);
  expect(api.calls.some((c) => c.path.startsWith("/api/v1/platform/"))).toBe(false);
  expectNoUnexpected(api);
});
