import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { DashboardSummary } from "../services/dashboard.ts";
import { dashboardJobs, dashboardStats } from "./dashboard.ts";
import { passwordStrength, registrationErrorMessage, validateRegistration } from "./registration.ts";
import { PUBLIC_PAGES, parseHash } from "./routes.ts";

const ok = { fullName: "Ada Lovelace", email: "ada@example.com", password: "Correct-Horse-Battery-9", confirm: "Correct-Horse-Battery-9" };

describe("registration rules (mirror of RegisterRequest)", () => {
  it("accepts a valid form", () => assert.deepEqual(validateRegistration(ok), {}));
  it("rejects blank names, bad e-mails and mismatched confirmation", () => {
    const e = validateRegistration({ fullName: "   ", email: "not-an-email", password: ok.password, confirm: "different-1A" });
    assert.ok(e.fullName && e.email && e.confirm);
  });
  it("applies the server's password rules", () => {
    assert.match(validateRegistration({ ...ok, password: "Short-1", confirm: "Short-1" }).password ?? "", /12/);
    assert.match(validateRegistration({ ...ok, password: "onlylowercaseletters", confirm: "onlylowercaseletters" }).password ?? "", /upper-case/);
    assert.match(validateRegistration({ ...ok, password: " Leading-space-123", confirm: " Leading-space-123" }).password ?? "", /space/);
    const long = "A1-" + "x".repeat(200);
    assert.match(validateRegistration({ ...ok, password: long, confirm: long }).password ?? "", /128/);
  });
  it("grades strength without replacing the rules", () => {
    assert.equal(passwordStrength("abc"), "weak");
    assert.equal(passwordStrength("Abcdefghijk1"), "fair");
    assert.equal(passwordStrength("Correct-Horse-Battery-9"), "strong");
  });
  it("explains server refusals", () => {
    assert.match(registrationErrorMessage(409, undefined), /already exists/);
    assert.match(registrationErrorMessage(403, "Accounts are created by invitation."), /invitation/);
    assert.match(registrationErrorMessage(429, undefined), /Too many/);
    assert.match(registrationErrorMessage(422, "password: too short"), /too short/);
  });
});

describe("registration routing", () => {
  it("is a public page reachable while signed out", () => {
    assert.ok(PUBLIC_PAGES.has("register"));
    assert.deepEqual(parseHash("#/register", (v) => PUBLIC_PAGES.has(v)), { page: "register" });
  });
  const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
  const app = strip(readFileSync(new URL("../App.tsx", import.meta.url), "utf8"));
  const nav = strip(readFileSync(new URL("../components/landing/LandingNav.tsx", import.meta.url), "utf8"));
  const login = strip(readFileSync(new URL("../pages/Login.tsx", import.meta.url), "utf8"));
  const page = strip(readFileSync(new URL("../pages/Register.tsx", import.meta.url), "utf8"));
  it("is wired into the shell, the landing CTA and the sign-in page", () => {
    assert.match(app, /route\.page === "register" && !signedIn/);
    assert.match(app, /route\.page === "login" \|\| route\.page === "register"\)\) navigateTo\(\{ page: "dashboard" \}/);
    assert.match(nav, /onClick=\{getStarted\}>Get Started/);
    assert.match(login, /canRegister && \(/);
  });
  it("asks the server whether sign-up is open and never renders HTML from input", () => {
    assert.match(page, /getRegistrationStatus\(/);
    assert.ok(!page.includes("dangerouslySetInnerHTML"));
    assert.match(page, /autoComplete=\{autoComplete\}/);
  });
});

// --------------------------------------------------------------------------
// Dashboard summary mapping
// --------------------------------------------------------------------------
const summary = (over: Partial<DashboardSummary> = {}): DashboardSummary => ({
  projects: 2, assets: 5, assets_added_7d: 1, scans_total: 7, scans_7d: 3,
  scans_by_status: { queued: 1, running: 1, completed: 4, failed: 1, cancelled: 0 },
  findings_total: 12, findings_active: 9, findings_active_critical: 2, findings_active_high: 3, findings_resolved_7d: 1,
  recent_jobs: [{ id: "j1", project_id: "p1", project_name: "Lab", asset_target: "https://api.lab.example", module: "api",
    scanner: "openapi-checks", status: "completed", queued_at: "2026-11-16T10:00:00Z", started_at: null, finished_at: null }],
  generated_at: "2026-11-16T10:00:00Z", ...over,
});

describe("dashboard figures come from the summary only", () => {
  it("maps real counts to the four cards", () => {
    const [assets, scans, open, critical] = dashboardStats(summary());
    assert.deepEqual([assets.value, scans.value, open.value, critical.value], [5, 7, 9, 2]);
    assert.match(assets.description, /2 projects/);
    assert.match(scans.description, /4 completed · 2 queued or running/);
    assert.equal(assets.trend?.value, "+1 new this week");
    assert.match(open.trend?.value ?? "", /1 resolved this week/);
  });
  it("shows a dash, not zero, for figures a viewer may not see", () => {
    const [assets, scans] = dashboardStats(summary({ assets: null, assets_added_7d: null, scans_total: null, scans_7d: null, scans_by_status: null, recent_jobs: null }));
    assert.equal(assets.value, "—");
    assert.equal(scans.value, "—");
    assert.equal(assets.trend, undefined);
    assert.equal(dashboardJobs(summary({ recent_jobs: null })), null);
  });
  it("maps recent jobs without inventing a findings count", () => {
    const [row] = dashboardJobs(summary()) ?? [];
    assert.equal(row.project, "Lab");
    assert.equal(row.assessmentType, "API Security");
    assert.equal(row.status, "Completed");
    assert.equal(row.findings, null);
  });
  it("the dashboard no longer imports synthetic statistics", () => {
    const dash = readFileSync(new URL("../pages/Dashboard.tsx", import.meta.url), "utf8");
    assert.doesNotMatch(dash, /overviewStats|recentScans|<DemoNotice/);
    assert.match(dash, /getDashboardSummary/);
  });
});

// --------------------------------------------------------------------------
// Service calls
// --------------------------------------------------------------------------
const realFetch = globalThis.fetch;
const { tokenStore } = await import("../services/api.ts");
const auth = await import("../services/auth.ts");
describe("registration service", () => {
  const calls: { url: string; method: string; body: unknown; auth: string | null }[] = [];
  beforeEach(() => {
    calls.length = 0; tokenStore.set("stale-token");
    globalThis.fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({ url: String(input), method: init?.method ?? "GET", body: init?.body ? JSON.parse(String(init.body)) : undefined, auth: headers.get("Authorization") });
      return new Response(JSON.stringify({ enabled: true, id: "u", email: "a@b.c", full_name: "A", role: "analyst", is_active: true }), { status: 200, headers: { "Content-Type": "application/json" } });
    };
  });
  afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });
  it("reads the public status and registers without sending a token", async () => {
    assert.deepEqual(await auth.getRegistrationStatus(), { enabled: true, id: "u", email: "a@b.c", full_name: "A", role: "analyst", is_active: true });
    await auth.registerAccount("a@b.c", "A", "Correct-Horse-Battery-9");
    assert.equal(calls[0].url, "http://127.0.0.1:8000/api/v1/auth/registration");
    assert.deepEqual([calls[1].method, calls[1].body], ["POST", { email: "a@b.c", full_name: "A", password: "Correct-Horse-Battery-9" }]);
    assert.equal(calls[1].auth, null);
  });
});

describe("settings page", () => {
  it("shares the server's password rules with sign-up", async () => {
    const { passwordRuleError } = await import("./registration.ts");
    assert.equal(passwordRuleError("Correct-Horse-Battery-9"), null);
    assert.match(passwordRuleError("Short-1") ?? "", /12/);
    assert.match(passwordRuleError("alllowercaseletters") ?? "", /upper-case/);
  });
  it("is routed and no longer a placeholder", () => {
    const app = readFileSync(new URL("../App.tsx", import.meta.url), "utf8");
    const placeholder = readFileSync(new URL("../pages/PlaceholderPage.tsx", import.meta.url), "utf8");
    const page = readFileSync(new URL("../pages/Settings.tsx", import.meta.url), "utf8");
    assert.match(app, /currentPage === "settings" \? \(\s*<SettingsPage \/>/);
    assert.doesNotMatch(placeholder, /settings: "Day 23"/);
    assert.match(page, /changePassword\(current, next\)/);
    assert.match(page, /getWorkerStatus\(/);
  });
  it("posts the password change with the session token", async () => {
    const seen: { url: string; body: unknown; auth: string | null }[] = [];
    tokenStore.set("tok");
    globalThis.fetch = async (input, init) => {
      seen.push({ url: String(input), body: JSON.parse(String(init?.body)), auth: new Headers(init?.headers).get("Authorization") });
      return new Response(JSON.stringify({ access_token: "fresh", token_type: "bearer", expires_in: 900 }),
        { status: 200, headers: { "Content-Type": "application/json" } });
    };
    try {
      await auth.changePassword("Old-Password-123", "New-Password-456");
      assert.equal(seen[0].url, "http://127.0.0.1:8000/api/v1/auth/change-password");
      assert.deepEqual(seen[0].body, { current_password: "Old-Password-123", new_password: "New-Password-456" });
      assert.equal(seen[0].auth, "Bearer tok");
      assert.equal(tokenStore.get(), "fresh");          // this tab continues with the new session
    } finally { globalThis.fetch = realFetch; tokenStore.clear(); }
  });
});
