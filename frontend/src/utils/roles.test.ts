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

// 2026-12-10 navigation redesign: groups by workflow (module-gated groups hidden while their modules are off).
const TENANT_GROUPS = ["Overview", "Engagements", "Security Assessment", "Scanning Operations", "Vulnerability Management", "Reporting"];
const ALL_GROUPS = ["Overview", "Engagements", "Security Assessment", "Scanning Operations", "Vulnerability Management",
  "Software Supply Chain", "Container Security", "Reporting", "Organisation", "Administration", "Platform"];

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
    assert.deepEqual(groups.map((g) => g.title), ALL_GROUPS);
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
  const SUPPLY = "Software Supply Chain";
  const VULN = "Vulnerability Management";
  // sbom-inventory: project-wide Component Inventory (checkpoint 5C.3), listed after the per-document views.
  const SUPPLY_KEYS = ["sbom-overview", "sbom-documents", "sbom-components", "sbom-dependencies", "sbom-inventory"];
  const enabled: EnabledModules = new Set<ModuleKey>(["sbom"]);
  const both: EnabledModules = new Set<ModuleKey>(["sbom", "sbom-vulnerabilities"]);
  const all: EnabledModules = new Set<ModuleKey>(["sbom", "sbom-vulnerabilities", "sbom-vex"]);
  const keysOf = (role: string, mods: EnabledModules, title: string) => visible(role, mods).find((g) => g.title === title)?.keys;

  it("every Software Supply Chain item belongs to the sbom module", () => {
    const group = groups.find((g) => g.title === SUPPLY);
    assert.deepEqual(group?.items.map((i) => [i.key, i.module]), SUPPLY_KEYS.map((k) => [k, "sbom"]));
  });

  it("Vulnerability Management holds the core Vulnerabilities page plus the SBOM vulnerability and VEX pages, each behind its own module", () => {
    const group = groups.find((g) => g.title === VULN);
    assert.deepEqual(group?.items.map((i) => [i.key, i.module]),
      [["vulnerabilities", undefined], ["sbom-vulnerabilities", "sbom-vulnerabilities"], ["sbom-vex", "sbom-vex"]]);
  });

  it("VEX appears only with its module enabled, after SBOM Vulnerabilities", () => {
    for (const role of ["admin", "analyst", "viewer"]) {
      assert.deepEqual(keysOf(role, all, VULN), ["vulnerabilities", "sbom-vulnerabilities", "sbom-vex"], role);
      assert.deepEqual(keysOf(role, both, VULN), ["vulnerabilities", "sbom-vulnerabilities"], role);
    }
    assert.deepEqual(visible("super_admin", all).map((g) => g.title), ["Platform"]);
  });

  it("SBOM Vulnerabilities appears only with its module enabled", () => {
    for (const role of ["admin", "analyst", "viewer"]) {
      assert.deepEqual(keysOf(role, enabled, VULN), ["vulnerabilities"], role);
      assert.deepEqual(keysOf(role, new Set<ModuleKey>(["sbom-vulnerabilities"]), VULN), ["vulnerabilities", "sbom-vulnerabilities"], role);
    }
    assert.deepEqual(visible("super_admin", both).map((g) => g.title), ["Platform"]);
  });

  it("Software Supply Chain is hidden for every role while the module is not enabled", () => {
    for (const role of ["super_admin", "admin", "analyst", "viewer", null]) {
      assert.ok(!visible(role).some((g) => g.title === SUPPLY), String(role));
    }
  });

  it("appears after Vulnerability Management for tenant roles once enabled; never for the Super Admin", () => {
    for (const role of ["admin", "analyst", "viewer"]) {
      const v = visible(role, enabled);
      const at = v.findIndex((g) => g.title === SUPPLY);
      assert.equal(v[at - 1]?.title, VULN, role);
      assert.deepEqual(v[at]?.keys, SUPPLY_KEYS, role);
    }
    assert.deepEqual(visible("super_admin", enabled).map((g) => g.title), ["Platform"]);
  });

  it("enabling the sbom module leaves every other group unchanged", () => {
    for (const role of ["admin", "analyst", "viewer", "super_admin"]) {
      assert.deepEqual(visible(role, enabled).filter((g) => g.title !== SUPPLY), visible(role), role);
    }
  });
});
