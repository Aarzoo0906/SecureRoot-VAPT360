import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import type { Invitation, OrgUser } from "../services/organization.ts";
import {
  ACCESS_STARTS_NOTE, accessLevelsFor, combineStates, accountActions, ADMIN_ACK, ADMIN_ACK_REQUIRED, ADMIN_PROJECTS_NOTE, buildTeamRows, dateKindLabel,
  DEFAULT_TEAM_FILTERS, defaultAccessFor, deliveryText, displayName, emptyMessage, filterTeamRows, filtersActive, hasErrors,
  INVITE_ROLE_HINTS, invitationsFor, invitationTeamStatus, invitedByText, lastSignInText, NO_EMPLOYEES, NO_MATCHES, NO_PENDING, ONLY_YOU,
  PROJECT_ACCESS_LABELS, PROJECT_FILTER_OPTIONS, projectAccessText, projectGrants, roleChangeBody, roleChangeConfirmation, SELF_REASON,
  sortTeamRows, STATUS_FILTER_OPTIONS, TEAM_STATUS_LABELS, TEAM_STATUS_TONES, teamErrorMessage, teamInvitationActions, validateInvite,
  type TeamFilters, type TeamRow,
} from "./teamMembers.ts";

const ORG = "22222222-2222-4222-8222-222222222222";
const ME = "00000000-0000-4000-8000-0000000000aa";

const user = (over: Partial<OrgUser> = {}): OrgUser => ({
  id: ME, email: "asha@acme.test", full_name: "Asha Admin", role: "admin", is_active: true, organization_id: ORG,
  created_at: "2026-11-01T00:00:00Z", last_login_at: "2026-11-25T09:00:00Z", invited_by_name: null, invited_by_email: null,
  invited_at: null, project_count: null, ...over,
});

let n = 0;
const inv = (over: Partial<Invitation> = {}): Invitation => ({
  id: `11111111-1111-4111-8111-${String(++n).padStart(12, "0")}`, organization_id: ORG, email: "new@acme.test", role: "analyst",
  created_at: "2026-11-24T12:00:00Z", expires_at: "2026-11-27T12:00:00Z", accepted_at: null, revoked_at: null, status: "open",
  full_name: null, invited_by_name: "Asha Admin", invited_by_email: "asha@acme.test", project_access: [], ...over,
});

const ANA = user({ id: "u-ana", email: "ana@acme.test", full_name: "Ana Analyst", role: "analyst", project_count: 2,
                   invited_by_name: "Asha Admin", invited_by_email: "asha@acme.test", invited_at: "2026-11-02T00:00:00Z" });
const VIC = user({ id: "u-vic", email: "vic@acme.test", full_name: "Vic Viewer", role: "viewer", project_count: 0, last_login_at: null });
const OLD = user({ id: "u-old", email: "old@acme.test", full_name: "Olu Old", role: "analyst", is_active: false, project_count: 1 });

const filters = (over: Partial<TeamFilters> = {}): TeamFilters => ({ ...DEFAULT_TEAM_FILTERS, ...over });
const emails = (rows: readonly TeamRow[]) => rows.map((r) => r.email);

describe("invitationTeamStatus", () => {
  it("maps open to pending and never-closed expired to expired", () => {
    assert.equal(invitationTeamStatus(inv({ status: "open" })), "pending");
    assert.equal(invitationTeamStatus(inv({ status: "expired" })), "expired");
  });
  it("hides accepted, revoked and superseded invitations", () => {
    assert.equal(invitationTeamStatus(inv({ status: "accepted", accepted_at: "2026-11-25T00:00:00Z" })), null);
    assert.equal(invitationTeamStatus(inv({ status: "revoked", revoked_at: "2026-11-25T00:00:00Z" })), null);
    assert.equal(invitationTeamStatus(inv({ status: "expired", revoked_at: "2026-11-25T00:00:00Z" })), null);
    assert.equal(invitationTeamStatus(inv({ status: "weird" as Invitation["status"] })), null);
  });
});

describe("buildTeamRows", () => {
  it("makes one account row per user with Active / Deactivated status", () => {
    const rows = buildTeamRows([user(), ANA, OLD], [], ME);
    assert.deepEqual(rows.map((r) => [r.kind, r.email, r.status]), [
      ["account", "asha@acme.test", "active"], ["account", "ana@acme.test", "active"], ["account", "old@acme.test", "deactivated"],
    ]);
    assert.equal(rows[0].isSelf, true);
    assert.equal(rows[1].isSelf, false);
    assert.equal(rows[0].key, `user:${ME}`);
    assert.equal(rows[1].invitedByName, "Asha Admin");
    assert.equal(rows[1].date, ANA.created_at);
  });
  it("adds pending and expired invitations but not accepted or revoked ones", () => {
    const rows = buildTeamRows([user()], [
      inv({ email: "p@acme.test" }),
      inv({ email: "e@acme.test", status: "expired" }),
      inv({ email: "a@acme.test", status: "accepted", accepted_at: "2026-11-25T00:00:00Z" }),
      inv({ email: "r@acme.test", status: "revoked", revoked_at: "2026-11-25T00:00:00Z" }),
    ], ME);
    assert.deepEqual(rows.filter((r) => r.kind === "invitation").map((r) => [r.email, r.status]), [["p@acme.test", "pending"], ["e@acme.test", "expired"]]);
  });
  it("never shows an invitation for an e-mail that has an account (case-insensitive)", () => {
    const rows = buildTeamRows([ANA], [inv({ email: "ANA@acme.test", status: "expired" })], ME);
    assert.deepEqual(emails(rows), ["ana@acme.test"]);
  });
  it("keeps only the newest invitation per e-mail", () => {
    const older = inv({ email: "dup@acme.test", status: "expired", created_at: "2026-11-01T00:00:00Z" });
    const newer = inv({ email: "dup@acme.test", status: "open", created_at: "2026-11-20T00:00:00Z" });
    const rows = buildTeamRows([], [newer, older]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].id, newer.id);
    assert.equal(buildTeamRows([], [older, newer])[0].id, newer.id);
  });
  it("carries the invitation name, inviter and project count", () => {
    const row = buildTeamRows([], [inv({ full_name: "  Nia New ", project_access: [
      { project_id: "p1", project_name: "Web", role: "analyst" }, { project_id: "p2", project_name: "API", role: "viewer" }] })])[0];
    assert.equal(row.name, "Nia New");
    assert.equal(row.projectCount, 2);
    assert.equal(row.invitedByName, "Asha Admin");
    assert.equal(row.lastLoginAt, null);
    assert.equal(row.key.startsWith("invitation:"), true);
    assert.equal(buildTeamRows([], [inv({ full_name: null })])[0].name, null);
  });
  it("treats Organisation Admins as all projects, whatever count is sent", () => {
    assert.equal(buildTeamRows([user({ project_count: 3 })], [])[0].projectCount, null);
    assert.equal(buildTeamRows([], [inv({ role: "admin" })])[0].projectCount, null);
  });
  it("does not mark anyone as self without a signed-in id", () => {
    assert.equal(buildTeamRows([user()], [], null)[0].isSelf, false);
  });
});

describe("labels", () => {
  it("status labels and distinct tones", () => {
    assert.deepEqual(TEAM_STATUS_LABELS, { active: "Active", pending: "Pending", expired: "Expired", deactivated: "Deactivated" });
    assert.equal(new Set(Object.values(TEAM_STATUS_TONES)).size, 4);
  });
  it("project access text", () => {
    assert.equal(projectAccessText({ role: "admin", projectCount: null }), "All projects");
    assert.equal(projectAccessText({ role: "admin", projectCount: 4 }), "All projects");
    assert.equal(projectAccessText({ role: "analyst", projectCount: 0 }), "No projects");
    assert.equal(projectAccessText({ role: "analyst", projectCount: 1 }), "1 project");
    assert.equal(projectAccessText({ role: "viewer", projectCount: 7 }), "7 projects");
    assert.equal(projectAccessText({ role: "viewer", projectCount: null }), "—");
  });
  it("names, inviter, last sign-in and date kind", () => {
    assert.equal(displayName({ name: null, email: "x@acme.test" }), "x@acme.test");
    assert.equal(displayName({ name: "X", email: "x@acme.test" }), "X");
    assert.equal(invitedByText({ invitedByName: "Asha", invitedByEmail: "a@acme.test" }), "Asha");
    assert.equal(invitedByText({ invitedByName: null, invitedByEmail: "a@acme.test" }), "a@acme.test");
    assert.equal(invitedByText({ invitedByName: null, invitedByEmail: null }), "—");
    assert.equal(lastSignInText(null, () => "x"), "Never");
    assert.equal(lastSignInText("2026-11-25T09:00:00Z", (iso) => `at ${iso}`), "at 2026-11-25T09:00:00Z");
    assert.equal(dateKindLabel({ kind: "account" }), "Joined");
    assert.equal(dateKindLabel({ kind: "invitation" }), "Invited");
  });
  it("never uses internal wording", () => {
    const text = JSON.stringify([STATUS_FILTER_OPTIONS, PROJECT_FILTER_OPTIONS, INVITE_ROLE_HINTS, PROJECT_ACCESS_LABELS,
                                 ADMIN_PROJECTS_NOTE, ACCESS_STARTS_NOTE, SELF_REASON, NO_EMPLOYEES, ONLY_YOU, NO_PENDING, NO_MATCHES]);
    assert.doesNotMatch(text, /membership origin|backfill|effective role|platform scope/i);
  });
  it("invitation role hints use the product wording", () => {
    assert.equal(INVITE_ROLE_HINTS.analyst, "Can perform permitted security assessment activities on assigned projects.");
    assert.equal(INVITE_ROLE_HINTS.viewer, "Can view assigned project information and reports without making changes.");
    assert.equal(INVITE_ROLE_HINTS.admin, "Can manage the organisation and its employees.");
  });
});

describe("filters, search and sorting", () => {
  const all = buildTeamRows([user(), ANA, VIC, OLD], [
    inv({ email: "pending@acme.test", full_name: "Pat Pending", project_access: [{ project_id: "p1", project_name: "Web", role: "analyst" }] }),
    inv({ email: "late@acme.test", status: "expired", role: "viewer" }),
    inv({ email: "boss@acme.test", role: "admin" }),
  ], ME);

  it("hides deactivated accounts by default and shows them on request", () => {
    assert.ok(!emails(filterTeamRows(all, filters())).includes("old@acme.test"));
    assert.deepEqual(emails(filterTeamRows(all, filters({ status: "deactivated" }))), ["old@acme.test"]);
    assert.equal(filterTeamRows(all, filters({ status: "all" })).length, all.length);
  });
  it("filters by each status", () => {
    assert.deepEqual(emails(filterTeamRows(all, filters({ status: "pending" }))).sort(), ["boss@acme.test", "pending@acme.test"]);
    assert.deepEqual(emails(filterTeamRows(all, filters({ status: "expired" }))), ["late@acme.test"]);
    assert.deepEqual(emails(filterTeamRows(all, filters({ status: "active" }))).sort(), ["ana@acme.test", "asha@acme.test", "vic@acme.test"]);
  });
  it("filters by role", () => {
    assert.deepEqual(emails(filterTeamRows(all, filters({ role: "viewer" }))).sort(), ["late@acme.test", "vic@acme.test"]);
    assert.deepEqual(emails(filterTeamRows(all, filters({ role: "admin" }))).sort(), ["asha@acme.test", "boss@acme.test"]);
  });
  it("filters by project access", () => {
    assert.deepEqual(emails(filterTeamRows(all, filters({ project: "has" }))).sort(), ["ana@acme.test", "pending@acme.test"]);
    assert.deepEqual(emails(filterTeamRows(all, filters({ project: "none" }))).sort(), ["late@acme.test", "vic@acme.test"]);
    assert.deepEqual(emails(filterTeamRows(all, filters({ project: "all-projects" }))).sort(), ["asha@acme.test", "boss@acme.test"]);
  });
  it("searches name or e-mail, case-insensitive and trimmed", () => {
    assert.deepEqual(emails(filterTeamRows(all, filters({ search: "  ANA " }))), ["ana@acme.test"]);
    assert.deepEqual(emails(filterTeamRows(all, filters({ search: "pat pend" }))), ["pending@acme.test"]);
    assert.deepEqual(emails(filterTeamRows(all, filters({ search: "late@" }))), ["late@acme.test"]);
    assert.equal(filterTeamRows(all, filters({ search: "nobody" })).length, 0);
  });
  it("combines filters", () => {
    assert.deepEqual(emails(filterTeamRows(all, filters({ status: "all", role: "analyst", project: "has" }))).sort(), ["ana@acme.test", "old@acme.test", "pending@acme.test"]);
  });
  it("knows when filters are active", () => {
    assert.equal(filtersActive(DEFAULT_TEAM_FILTERS), false);
    assert.equal(filtersActive(filters({ search: "  " })), false);
    assert.equal(filtersActive(filters({ search: "a" })), true);
    assert.equal(filtersActive(filters({ status: "all" })), true);
    assert.equal(filtersActive(filters({ project: "none" })), true);
  });
  it("sorts by status then name without mutating", () => {
    const input = [...all];
    const sorted = sortTeamRows(input);
    assert.deepEqual(sorted.map((r) => r.status), ["active", "active", "active", "pending", "pending", "expired", "deactivated"]);
    assert.deepEqual(emails(sorted.slice(0, 3)), ["ana@acme.test", "asha@acme.test", "vic@acme.test"]);
    assert.deepEqual(emails(sorted.slice(3, 5)), ["boss@acme.test", "pending@acme.test"]);
    assert.deepEqual(input, all);
  });
});

describe("emptyMessage", () => {
  it("the prompt shown under the admin's own row does not claim the list is empty", () => {
    assert.doesNotMatch(ONLY_YOU, /^No /);
    assert.notEqual(ONLY_YOU, NO_EMPLOYEES);
  });
  it("no employees besides self and no invitations", () => {
    const rows = buildTeamRows([user()], [], ME);
    assert.equal(emptyMessage(rows, [], DEFAULT_TEAM_FILTERS), NO_EMPLOYEES);
    assert.equal(emptyMessage([], [], DEFAULT_TEAM_FILTERS), NO_EMPLOYEES);
  });
  it("pending filter with nothing pending", () => {
    const rows = buildTeamRows([user(), ANA], [], ME);
    assert.equal(emptyMessage(rows, [], filters({ status: "pending" })), NO_PENDING);
  });
  it("other filters", () => {
    const rows = buildTeamRows([user(), ANA], [], ME);
    assert.equal(emptyMessage(rows, [], filters({ search: "zzz" })), NO_MATCHES);
    assert.equal(emptyMessage(buildTeamRows([user()], [], ME), [], filters({ search: "zzz" })), NO_MATCHES);
  });
  it("nothing to say when rows are visible", () => {
    const rows = buildTeamRows([user()], [], ME);
    assert.equal(emptyMessage(rows, rows, DEFAULT_TEAM_FILTERS), null);
  });
});

describe("row actions", () => {
  const [self, ana] = buildTeamRows([user(), ANA], [], ME);
  it("offers details, role change and (de)activation on other accounts", () => {
    assert.deepEqual(accountActions(ana, "admin"), { details: true, changeRole: true, toggleActive: true });
  });
  it("disables role change and deactivation on the signed-in account, with a reason", () => {
    assert.deepEqual(accountActions(self, "admin"), { details: true, changeRole: false, toggleActive: false, disabledReason: SELF_REASON });
  });
  it("offers nothing to other roles", () => {
    for (const role of ["analyst", "viewer", "super_admin", null, undefined]) {
      assert.deepEqual(accountActions(ana, role), { details: false, changeRole: false, toggleActive: false }, String(role));
    }
  });
  it("invitation actions: resend pending and expired, revoke pending only", () => {
    const [pending] = buildTeamRows([], [inv({ status: "open" })]);
    const [expired] = buildTeamRows([], [inv({ status: "expired" })]);
    assert.deepEqual(teamInvitationActions(pending, "admin"), { resend: true, revoke: true });
    assert.deepEqual(teamInvitationActions(expired, "admin"), { resend: true, revoke: false });
    assert.deepEqual(teamInvitationActions(pending, "analyst"), { resend: false, revoke: false });
    assert.deepEqual(teamInvitationActions(ana, "admin"), { resend: false, revoke: false });
  });
});

describe("role change", () => {
  const label = (r: string) => ({ admin: "Organisation Admin", analyst: "Security Analyst", viewer: "Viewer" } as Record<string, string>)[r] ?? r;
  it("a normal change names both roles", () => {
    const c = roleChangeConfirmation("Ana", "analyst", "viewer", label);
    assert.equal(c.promotion, false);
    assert.equal(c.confirmLabel, "Change role");
    assert.match(c.body, /Ana will become Viewer \(Security Analyst now\)/);
  });
  it("promotion to Organisation Admin is a stronger confirmation", () => {
    const c = roleChangeConfirmation("Ana", "analyst", "admin", label);
    assert.equal(c.promotion, true);
    assert.match(c.title, /Organisation Admin/);
    assert.match(c.body, /every project/);
    assert.match(ADMIN_ACK, /manage the organisation and its employees/);
  });
  it("sends confirm_admin only for an acknowledged promotion", () => {
    assert.deepEqual(roleChangeBody("admin", true), { role: "admin", confirm_admin: true });
    assert.deepEqual(roleChangeBody("admin", false), { role: "admin" });
    assert.deepEqual(roleChangeBody("viewer", true), { role: "viewer" });
  });
});

describe("invitation form", () => {
  it("access levels per role", () => {
    assert.deepEqual(accessLevelsFor("analyst"), ["analyst", "viewer"]);
    assert.deepEqual(accessLevelsFor("viewer"), ["viewer"]);
    assert.deepEqual(accessLevelsFor("admin"), []);
    assert.equal(defaultAccessFor("analyst"), "analyst");
    assert.equal(defaultAccessFor("viewer"), "viewer");
    assert.deepEqual(PROJECT_ACCESS_LABELS, { analyst: "Can work on", viewer: "View only" });
  });
  it("grants: none for admins, view-only for viewers, sorted", () => {
    const selected = { p2: "analyst" as const, p1: "viewer" as const };
    assert.deepEqual(projectGrants(selected, "analyst"), [{ project_id: "p1", role: "viewer" }, { project_id: "p2", role: "analyst" }]);
    assert.deepEqual(projectGrants(selected, "viewer"), [{ project_id: "p1", role: "viewer" }, { project_id: "p2", role: "viewer" }]);
    assert.deepEqual(projectGrants(selected, "admin"), []);
    assert.deepEqual(projectGrants({}, "analyst"), []);
  });
  it("validation", () => {
    assert.equal(hasErrors(validateInvite({ name: "", email: "x@acme.test", role: "analyst", adminAcknowledged: false })), false);
    assert.match(validateInvite({ name: "", email: "", role: "analyst", adminAcknowledged: false }).email ?? "", /e-mail/);
    assert.match(validateInvite({ name: "", email: "nope", role: "analyst", adminAcknowledged: false }).email ?? "", /valid/);
    assert.equal(validateInvite({ name: "x".repeat(151), email: "x@acme.test", role: "viewer", adminAcknowledged: false }).name, "Use at most 150 characters.");
    assert.equal(validateInvite({ name: "", email: "x@acme.test", role: "admin", adminAcknowledged: false }).adminAcknowledged, ADMIN_ACK_REQUIRED);
    assert.equal(hasErrors(validateInvite({ name: "", email: "x@acme.test", role: "admin", adminAcknowledged: true })), false);
  });
  it("delivery text never claims an e-mail that was not sent", () => {
    const invitation = { email: "x@acme.test" };
    assert.match(deliveryText({ emailed: true, dev_invite_url: null, invitation }), /was sent to x@acme\.test/);
    const dev = deliveryText({ emailed: false, dev_invite_url: "http://x/#/accept-invitation?token=t", invitation });
    assert.match(dev, /^No e-mail was sent/);
    assert.match(dev, /development link/);
    assert.doesNotMatch(dev, /token/);
    assert.equal(deliveryText({ emailed: false, dev_invite_url: null, invitation }), "No e-mail was sent.");
  });
});

describe("teamErrorMessage", () => {
  it("shows the server detail for conflicts, validation and not found", () => {
    for (const [status, detail] of [
      [409, "You cannot deactivate or demote your own account"],
      [409, "An organisation needs at least one active Organisation Admin"],
      [422, "Confirm that this person should become an Organisation Admin"],
      [422, "A viewer can only be given viewer access"],
      [404, "Project not found"],
    ] as const) {
      assert.equal(teamErrorMessage(new ApiError("x", status, detail)), detail);
    }
  });
  it("maps 429 and 403, and falls back", () => {
    assert.match(teamErrorMessage(new ApiError("x", 429)), /Too many requests/);
    assert.match(teamErrorMessage(new ApiError("x", 403)), /Organisation Admins/);
    assert.equal(teamErrorMessage(new ApiError("", null), "Nope."), "Nope.");
    assert.equal(teamErrorMessage(new Error("boom")), "boom");
  });
});

describe("invitationsFor", () => {
  it("returns every invitation for the e-mail, newest first", () => {
    const a = inv({ email: "Ana@acme.test", created_at: "2026-11-01T00:00:00Z", status: "accepted" });
    const b = inv({ email: "ana@acme.test", created_at: "2026-10-01T00:00:00Z", status: "expired" });
    const c = inv({ email: "other@acme.test" });
    assert.deepEqual(invitationsFor([b, c, a], "ana@acme.test").map((i) => i.id), [a.id, b.id]);
  });
});

describe("combineStates", () => {
  const ready = <T,>(data: T) => ({ kind: "ready" as const, data });
  const loading = { kind: "loading" as const };
  const error = (message: string) => ({ kind: "error" as const, message, error: new Error(message) });
  it("is ready only when both are ready", () => {
    assert.deepEqual(combineStates(ready(1), ready("a")), { kind: "ready", data: [1, "a"] });
    assert.deepEqual(combineStates(ready(1), loading), { kind: "loading" });
    assert.deepEqual(combineStates(loading, ready(1)), { kind: "loading" });
  });
  it("reports the first error", () => {
    assert.equal(combineStates(error("users"), error("invitations")).kind, "error");
    assert.equal((combineStates(error("users"), loading) as { message: string }).message, "users");
    assert.equal((combineStates(ready(1), error("invitations")) as { message: string }).message, "invitations");
  });
});
