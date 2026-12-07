import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { PageKey } from "../types/index.ts";
import {
  canAccessPage, filterGroupsForRole, homePageFor, isOrgAdmin, isSuperAdmin, ORGANISATION_PAGES, PLATFORM_PAGES, roleDescription, roleLabel,
} from "./roles.ts";
import { filterGroupsForModules, NO_MODULES, type EnabledModules, type ModuleKey } from "./modules.ts";

// navigation.ts imports icon components, so its groups are read as source text
// (as navigation.test.ts does) and fed to the same pure filters the sidebar
// uses: role first, then optional modules (none enabled unless a test says so).
const source = readFileSync(new URL("../components/navigation/navigation.ts", import.meta.url), "utf8");
const groups = [...source.matchAll(/title:\s*"([^"]+)",\s*items:\s*\[([\s\S]*?)\]\s*,?\s*\}/g)].map((m) => ({
  title: m[1],
  items: [...m[2].matchAll(/\{\s*key:\s*"([^"]+)"([^}]*)\}/g)].map((k) => ({
    key: k[1] as PageKey, module: (/module:\s*"([^"]+)"/.exec(k[2])?.[1] as ModuleKey | undefined),
  })),
}));
const visible = (role: string | null, enabled: EnabledModules = NO_MODULES) =>
  filterGroupsForModules(filterGroupsForRole(groups, role), enabled).map((g) => ({ title: g.title, keys: g.items.map((i) => i.key) }));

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
  it("describes the tenant roles in the exact product wording", () => {
    assert.equal(roleDescription("admin"), "Manages organisation, employees and settings.");
    assert.equal(roleDescription("analyst"), "Can work on assigned security projects.");
    assert.equal(roleDescription("viewer"), "Can view assigned projects and reports.");
    assert.equal(roleDescription("super_admin"), "");
    assert.equal(roleDescription(null), "");
    assert.equal(roleDescription("auditor"), "");
  });
  it("predicates", () => {
    assert.ok(isSuperAdmin("super_admin") && !isSuperAdmin("admin"));
    assert.ok(isOrgAdmin("admin") && !isOrgAdmin("super_admin") && !isOrgAdmin("analyst"));
  });
});

describe("role → navigation", () => {
  it("parses every group from navigation.ts", () => {
    assert.deepEqual(groups.map((g) => g.title), [...TENANT_GROUPS, "SBOM Management", "Container Security", "Organisation", "Administration", "Platform"]);
  });

  it("super admin sees only the Platform group", () => {
    assert.deepEqual(visible("super_admin"), [{ title: "Platform", keys: ["platform-overview", "platform-organizations", "platform-audit", "system-health"] }]);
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
    assert.equal(canAccessPage("super_admin", "platform-audit"), true);
    for (const role of ["admin", "analyst", "viewer"]) {
      assert.equal(canAccessPage(role, "platform-overview"), false, role);
      assert.equal(canAccessPage(role, "platform-audit"), false, role);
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

describe("viewer navigation (read-only tenant role)", () => {
  it("sees every tenant page it can read, and nothing from Organisation or Platform", () => {
    const v = visible("viewer");
    assert.deepEqual(v.map((g) => g.title), [...TENANT_GROUPS, "Administration"]);
    const keys = v.flatMap((g) => g.keys);
    for (const page of ["dashboard", "projects", "assets", "scan-history", "vulnerabilities", "reports"] as PageKey[]) {
      assert.ok(keys.includes(page), page);
      assert.equal(canAccessPage("viewer", page), true, page);
    }
  });
  it("cannot open organisation or platform pages by direct link", () => {
    for (const page of [...ORGANISATION_PAGES, ...PLATFORM_PAGES]) assert.equal(canAccessPage("viewer", page), false, page);
  });
  it("lands on the dashboard", () => {
    assert.equal(homePageFor("viewer"), "dashboard");
  });
});

describe("optional SBOM module navigation", () => {
  // sbom-inventory: project-wide Component Inventory (checkpoint 5C.3).
  const SBOM_KEYS = ["sbom-overview", "sbom-documents", "sbom-inventory", "sbom-components", "sbom-dependencies"];
  const enabled: EnabledModules = new Set<ModuleKey>(["sbom"]);
  // Phase 2A (2A.4): the vulnerability page follows Component Inventory and belongs to its own module.
  const ALL_KEYS = ["sbom-overview", "sbom-documents", "sbom-inventory", "sbom-vulnerabilities", "sbom-components", "sbom-dependencies"];
  const both: EnabledModules = new Set<ModuleKey>(["sbom", "sbom-vulnerabilities"]);
  // Phase 2B: the VEX page follows SBOM Vulnerabilities and belongs to its own module.
  const WITH_VEX = ["sbom-overview", "sbom-documents", "sbom-inventory", "sbom-vulnerabilities", "sbom-vex", "sbom-components", "sbom-dependencies"];
  const all: EnabledModules = new Set<ModuleKey>(["sbom", "sbom-vulnerabilities", "sbom-vex"]);

  it("every SBOM item belongs to the sbom module, except the vulnerabilities and VEX pages", () => {
    const group = groups.find((g) => g.title === "SBOM Management");
    assert.deepEqual(group?.items.map((i) => [i.key, i.module]), WITH_VEX.map((k) => [k, k === "sbom-vulnerabilities" ? "sbom-vulnerabilities" : k === "sbom-vex" ? "sbom-vex" : "sbom"]));
  });

  it("VEX appears only with its module enabled, after SBOM Vulnerabilities", () => {
    for (const role of ["admin", "analyst", "viewer"]) {
      assert.deepEqual(visible(role, all)[TENANT_GROUPS.length]?.keys, WITH_VEX, role);
      assert.ok(!visible(role, both)[TENANT_GROUPS.length]?.keys.includes("sbom-vex"), role);
    }
    assert.deepEqual(visible("super_admin", all).map((g) => g.title), ["Platform"]);
  });

  it("SBOM Vulnerabilities appears only with both modules enabled", () => {
    for (const role of ["admin", "analyst", "viewer"]) {
      assert.deepEqual(visible(role, both)[TENANT_GROUPS.length]?.keys, ALL_KEYS, role);
      const onlyVulns = visible(role, new Set<ModuleKey>(["sbom-vulnerabilities"])).find((g) => g.title === "SBOM Management");
      assert.deepEqual(onlyVulns?.keys ?? ["sbom-vulnerabilities"], ["sbom-vulnerabilities"], role);
    }
    assert.deepEqual(visible("super_admin", both).map((g) => g.title), ["Platform"]);
  });

  it("is hidden for every role while the module is not enabled", () => {
    for (const role of ["super_admin", "admin", "analyst", "viewer", null]) {
      assert.ok(!visible(role).some((g) => g.title === "SBOM Management"), String(role));
    }
  });

  it("appears after Vulnerability Management for tenant roles once enabled; never for the Super Admin", () => {
    for (const role of ["admin", "analyst", "viewer"]) {
      const v = visible(role, enabled);
      assert.equal(v[TENANT_GROUPS.length]?.title, "SBOM Management", role);
      assert.deepEqual(v[TENANT_GROUPS.length]?.keys, SBOM_KEYS, role);
    }
    assert.deepEqual(visible("super_admin", enabled).map((g) => g.title), ["Platform"]);
  });

  it("enabling the module leaves every other group unchanged", () => {
    for (const role of ["admin", "analyst", "viewer", "super_admin"]) {
      assert.deepEqual(visible(role, enabled).filter((g) => g.title !== "SBOM Management"), visible(role), role);
    }
  });
});
