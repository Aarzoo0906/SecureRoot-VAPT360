import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import type { PlatformUser } from "../services/platform.ts";
import {
  buildPlatformUserQuery, EMPTY_FILTERS, groupByOrganization, hasActiveFilters, LAST_ADMIN_REASON, mergeUser, platformUserErrorMessage,
  platformUsersKey, roleDisplay, sortPlatformUsers, statusActionBlockedReason, statusActionFor, statusConfirmation, statusLabel,
  statusSuccessMessage,
} from "./platformUsers.ts";

const ORG_A = "aaaaaaaa-0000-4000-8000-000000000001";
const ORG_B = "bbbbbbbb-0000-4000-8000-000000000002";

const make = (over: Partial<PlatformUser>): PlatformUser => ({
  id: "u", email: "u@example.test", full_name: "U", role: "analyst", is_active: true, organization_id: ORG_A,
  created_at: "2026-11-20T10:00:00Z", updated_at: "2026-11-20T10:00:00Z", organization_name: "Acme", organization_slug: "acme",
  organization_status: "active", manageable: false, last_active_admin: false, ...over,
});

const admin = make({ id: "a1", email: "admin@acme.test", full_name: "Asha Admin", role: "admin", manageable: true, last_active_admin: true });
const analyst = make({ id: "a2", email: "ana@acme.test", full_name: "Ana Analyst", role: "analyst" });
const viewer = make({ id: "a3", email: "vic@acme.test", full_name: "Vic Viewer", role: "viewer" });
const betaAdmin = make({ id: "b1", email: "admin@beta.test", full_name: "Bo Admin", role: "admin", manageable: true,
                         organization_id: ORG_B, organization_name: "Beta", organization_slug: "beta" });

describe("role and status display", () => {
  it("labels roles with the shared role labels", () => {
    assert.equal(roleDisplay("admin").label, "Organisation Admin");
    assert.equal(roleDisplay("analyst").label, "Security Analyst");
    assert.equal(roleDisplay("viewer").label, "Viewer");
  });
  it("distinguishes Organisation Admins from Analysts and Viewers", () => {
    assert.deepEqual(roleDisplay("admin"), { label: "Organisation Admin", isOrgAdmin: true, tone: "primary" });
    assert.equal(roleDisplay("analyst").isOrgAdmin, false);
    assert.equal(roleDisplay("viewer").isOrgAdmin, false);
    assert.equal(roleDisplay("viewer").tone, "info");
  });
  it("shows an unknown role as-is and not as an admin", () => {
    assert.deepEqual(roleDisplay("auditor"), { label: "auditor", isOrgAdmin: false, tone: "info" });
  });
  it("labels account status", () => {
    assert.equal(statusLabel(true), "Active");
    assert.equal(statusLabel(false), "Inactive");
  });
});

describe("sorting and grouping by organisation", () => {
  it("sorts by organisation, admins first, then name, without mutating", () => {
    const input = [betaAdmin, viewer, analyst, admin];
    const sorted = sortPlatformUsers(input);
    assert.deepEqual(sorted.map((u) => u.id), ["a1", "a2", "a3", "b1"]);
    assert.deepEqual(input.map((u) => u.id), ["b1", "a3", "a2", "a1"]);
  });
  it("groups per organisation and counts active admins", () => {
    const groups = groupByOrganization([betaAdmin, viewer, admin, analyst, make({ id: "a4", role: "admin", manageable: true, is_active: false, full_name: "Zed" })]);
    assert.deepEqual(groups.map((g) => [g.organizationName, g.users.map((u) => u.id), g.activeAdmins]), [
      ["Acme", ["a1", "a4", "a2", "a3"], 1],
      ["Beta", ["b1"], 1],
    ]);
    assert.equal(groups[0].organizationSlug, "acme");
    assert.deepEqual(groupByOrganization([]), []);
  });
});

describe("status action visibility", () => {
  it("offers deactivate/activate to a Super Admin for Organisation Admins", () => {
    assert.equal(statusActionFor(admin, "super_admin"), "deactivate");
    assert.equal(statusActionFor({ ...admin, is_active: false }, "super_admin"), "activate");
  });
  it("offers nothing for analysts and viewers (managed by their Organisation Admin)", () => {
    assert.equal(statusActionFor(analyst, "super_admin"), null);
    assert.equal(statusActionFor(viewer, "super_admin"), null);
    assert.equal(statusActionFor({ ...analyst, is_active: false }, "super_admin"), null);
  });
  it("offers nothing to anyone who is not a Super Admin", () => {
    for (const role of ["admin", "analyst", "viewer", "", null, undefined, "SUPER_ADMIN"]) {
      assert.equal(statusActionFor(admin, role), null, String(role));
      assert.equal(statusActionFor({ ...admin, is_active: false }, role), null, String(role));
    }
  });
  it("trusts neither flag alone: manageable must agree with the admin role", () => {
    assert.equal(statusActionFor({ ...analyst, manageable: true }, "super_admin"), null);
    assert.equal(statusActionFor({ ...admin, manageable: false }, "super_admin"), null);
  });
});

describe("last active admin guard", () => {
  it("blocks deactivating the last active admin with a reason", () => {
    assert.equal(statusActionBlockedReason(admin, "deactivate"), LAST_ADMIN_REASON);
    assert.match(LAST_ADMIN_REASON, /last active Organisation Admin/);
  });
  it("allows deactivating an admin who is not the last one", () => {
    assert.equal(statusActionBlockedReason(betaAdmin, "deactivate"), null);
  });
  it("never blocks activation or a missing action", () => {
    assert.equal(statusActionBlockedReason({ ...admin, is_active: false }, "activate"), null);
    assert.equal(statusActionBlockedReason(admin, null), null);
  });
});

describe("confirmation text", () => {
  it("says a deactivated account loses access immediately and its sessions end", () => {
    const c = statusConfirmation(admin, "deactivate");
    assert.equal(c.tone, "danger");
    assert.equal(c.confirmLabel, "Deactivate");
    assert.match(c.title, /Deactivate/);
    assert.match(c.body, /admin@acme\.test/);
    assert.match(c.body, /Acme/);
    assert.match(c.body, /lose access immediately/);
    assert.match(c.body, /sessions end/);
  });
  it("explains activation without danger styling", () => {
    const c = statusConfirmation(admin, "activate");
    assert.equal(c.tone, "default");
    assert.equal(c.confirmLabel, "Activate");
    assert.match(c.body, /sign in again/);
  });
  it("words the success toast from the server's record", () => {
    assert.equal(statusSuccessMessage({ is_active: false }), "Organisation Admin deactivated");
    assert.equal(statusSuccessMessage({ is_active: true }), "Organisation Admin activated");
  });
});

describe("error mapping", () => {
  it("explains 403 with the server's reason when given", () => {
    assert.equal(platformUserErrorMessage(new ApiError("x", 403, "Analysts and viewers are managed by their Organisation Admin")),
      "Not allowed: Analysts and viewers are managed by their Organisation Admin");
    assert.match(platformUserErrorMessage(new ApiError("x", 403, null)), /Organisation Admin.*operator CLI/);
  });
  it("explains 404", () => {
    assert.equal(platformUserErrorMessage(new ApiError("x", 404, "Not found")), "This user no longer exists.");
  });
  it("shows the server's 409 detail (last admin, self) or a generic explanation", () => {
    assert.equal(platformUserErrorMessage(new ApiError("x", 409, "Cannot deactivate the last active Organisation Admin")),
      "Cannot deactivate the last active Organisation Admin");
    assert.match(platformUserErrorMessage(new ApiError("x", 409, null)), /at least one active Organisation Admin/);
  });
  it("explains 422", () => {
    assert.match(platformUserErrorMessage(new ApiError("x", 422, "bad")), /not valid/);
  });
  it("falls back to the shared admin wording for other errors", () => {
    assert.equal(platformUserErrorMessage(new ApiError("Unable to reach the backend API", null)), "Unable to reach the backend API");
    assert.equal(platformUserErrorMessage("weird"), "The status was not changed.");
  });
});

describe("row merge", () => {
  it("replaces only the updated row", () => {
    const rows = [admin, analyst];
    const merged = mergeUser(rows, { ...admin, is_active: false, last_active_admin: false });
    assert.equal(merged[0].is_active, false);
    assert.equal(merged[1], analyst);
    assert.equal(rows[0].is_active, true);
  });
});

describe("filter → query", () => {
  it("sends only the limit when no filter is set", () => {
    assert.deepEqual(buildPlatformUserQuery(EMPTY_FILTERS), { limit: 500 });
    assert.equal(hasActiveFilters(EMPTY_FILTERS), false);
  });
  it("maps every filter to its query parameter", () => {
    assert.deepEqual(buildPlatformUserQuery({ organizationId: ORG_A, role: "admin", status: "inactive", search: "  acme  " }, 100), {
      limit: 100, organization_id: ORG_A, role: "admin", is_active: "false", search: "acme",
    });
    assert.equal(buildPlatformUserQuery({ status: "active" }).is_active, "true");
    assert.equal(hasActiveFilters({ ...EMPTY_FILTERS, search: "x" }), true);
    assert.equal(hasActiveFilters({ ...EMPTY_FILTERS, search: "   " }), false);
  });
  it("drops unknown or unsafe values and caps search length", () => {
    const q = buildPlatformUserQuery({ organizationId: "../x?y", role: "super_admin" as never, status: "maybe" as never, search: "s".repeat(150) });
    assert.deepEqual(Object.keys(q).sort(), ["limit", "search"]);
    assert.equal(q.search?.length, 100);
  });
  it("builds a key that changes with every query input", () => {
    const base = platformUsersKey(buildPlatformUserQuery(EMPTY_FILTERS));
    assert.equal(base, platformUsersKey(buildPlatformUserQuery({ search: " " })));
    assert.notEqual(base, platformUsersKey(buildPlatformUserQuery({ role: "viewer" })));
    assert.notEqual(base, platformUsersKey(buildPlatformUserQuery({ organizationId: ORG_A })));
    assert.notEqual(base, platformUsersKey(buildPlatformUserQuery({ status: "active" })));
  });
});
