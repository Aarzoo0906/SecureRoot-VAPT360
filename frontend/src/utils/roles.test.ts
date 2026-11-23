import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { PageKey } from "../types/index.ts";
import { canAccessPage, filterGroupsForRole, homePageFor, isOrgAdmin, isSuperAdmin, ORGANISATION_PAGES, PLATFORM_PAGES, roleLabel } from "./roles.ts";

// navigation.ts imports icon components, so its groups are read as source text
// (as navigation.test.ts does) and fed to the same pure filter the sidebar uses.
const source = readFileSync(new URL("../components/navigation/navigation.ts", import.meta.url), "utf8");
const groups = [...source.matchAll(/title:\s*"([^"]+)",\s*items:\s*\[([\s\S]*?)\]\s*,?\s*\}/g)].map((m) => ({
  title: m[1],
  items: [...m[2].matchAll(/key:\s*"([^"]+)"/g)].map((k) => ({ key: k[1] as PageKey })),
}));
const visible = (role: string | null) => filterGroupsForRole(groups, role).map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }));

const TENANT_GROUPS = ["Main", "Security Assessment", "Vulnerability Management"];

describe("role labels", () => {
  it("uses the product names everywhere", () => {
    assert.equal(roleLabel("super_admin"), "Super Admin");
    assert.equal(roleLabel("admin"), "Organisation Admin");
    assert.equal(roleLabel("analyst"), "Security Analyst");
    assert.equal(roleLabel("viewer"), "Viewer");
  });
  it("never invents a label", () => {
    assert.equal(roleLabel(undefined), "—");
    assert.equal(roleLabel(null), "—");
    assert.equal(roleLabel("auditor"), "auditor");
  });
  it("predicates", () => {
    assert.ok(isSuperAdmin("super_admin") && !isSuperAdmin("admin"));
    assert.ok(isOrgAdmin("admin") && !isOrgAdmin("super_admin") && !isOrgAdmin("analyst"));
  });
});

describe("role → navigation", () => {
  it("parses every group from navigation.ts", () => {
    assert.deepEqual(groups.map((g) => g.title), [...TENANT_GROUPS, "Organisation", "Administration", "Platform"]);
  });

  it("super admin sees only the Platform group", () => {
    assert.deepEqual(visible("super_admin"), [{ title: "Platform", keys: ["platform-overview", "platform-organizations", "system-health"] }]);
  });

  it("organisation admin sees the tenant groups plus Organisation, never Platform", () => {
    const v = visible("admin");
    assert.deepEqual(v.map((g) => g.title), [...TENANT_GROUPS, "Organisation", "Administration"]);
    assert.deepEqual(v.find((g) => g.title === "Organisation")?.keys, ["organization-profile", "organization-users", "audit-activity"]);
  });

  it("analysts and viewers see the tenant groups without admin pages", () => {
    for (const role of ["analyst", "viewer"]) {
      const v = visible(role);
      assert.deepEqual(v.map((g) => g.title), [...TENANT_GROUPS, "Administration"], role);
      const keys = v.flatMap((g) => g.keys);
      for (const page of [...ORGANISATION_PAGES, ...PLATFORM_PAGES]) assert.ok(!keys.includes(page), `${role} ${page}`);
      assert.ok(keys.includes("reports"), `${role} keeps reports (history is readable by members)`);
    }
  });

  it("signed out sees nothing", () => {
    assert.deepEqual(visible(null), []);
  });
});

describe("page access (direct hash navigation)", () => {
  it("blocks tenant pages for the super admin and platform pages for tenants", () => {
    assert.equal(canAccessPage("super_admin", "dashboard"), false);
    assert.equal(canAccessPage("super_admin", "vulnerabilities"), false);
    assert.equal(canAccessPage("super_admin", "organization-users"), false);
    assert.equal(canAccessPage("super_admin", "platform-organizations"), true);
    for (const role of ["admin", "analyst", "viewer"]) {
      assert.equal(canAccessPage(role, "platform-overview"), false, role);
      assert.equal(canAccessPage(role, "dashboard"), true, role);
    }
  });
  it("organisation pages are for Organisation Admins only", () => {
    assert.equal(canAccessPage("admin", "audit-activity"), true);
    assert.equal(canAccessPage("analyst", "audit-activity"), false);
    assert.equal(canAccessPage("viewer", "organization-profile"), false);
  });
  it("public pages are always reachable; unknown roles get nothing else", () => {
    for (const page of ["home", "login", "forgot-password", "reset-password", "accept-invitation"] as PageKey[]) {
      assert.equal(canAccessPage(null, page), true, page);
      assert.equal(canAccessPage("super_admin", page), true, page);
    }
    assert.equal(canAccessPage("auditor", "dashboard"), false);
    assert.equal(canAccessPage(null, "dashboard"), false);
  });
  it("home page per role", () => {
    assert.equal(homePageFor("super_admin"), "platform-overview");
    assert.equal(homePageFor("admin"), "dashboard");
    assert.equal(homePageFor("viewer"), "dashboard");
  });
});
