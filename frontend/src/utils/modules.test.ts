import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { PageKey } from "../types/index.ts";
import {
  enabledModuleKeys, filterGroupsForModules, isItemAvailable, KNOWN_MODULE_KEYS, modulesInNavigation, NO_MODULES,
  moduleGate, parseModuleList, type ModuleKey,
} from "./modules.ts";
import { filterGroupsForRole } from "./roles.ts";

type Item = { key: PageKey; label: string; module?: ModuleKey };
type Group = { title: string; items: Item[] };

// A navigation shaped like navigation.ts (which imports icons and is checked as source text below).
const groups: Group[] = [
  { title: "Main", items: [{ key: "dashboard", label: "Dashboard" }, { key: "projects", label: "Projects" }] },
  { title: "Organisation", items: [{ key: "organization-users", label: "Team Members" }] },
  { title: "Platform", items: [{ key: "platform-overview", label: "Platform Overview" }] },
];
// Hypothetical module items: real ones are added only together with their page.
const withModule: Group[] = [
  ...groups,
  { title: "Software Supply Chain", items: [{ key: "reports", label: "Module page", module: "sbom" }] },
  { title: "Main+", items: [{ key: "assets", label: "Assets" }, { key: "clients", label: "Module item", module: "sbom" }] },
];
const SBOM = { key: "sbom", name: "SBOM Management", description: "Software Bill of Materials management and ingestion", version: "1.0.0" };

describe("module list parsing (fail closed)", () => {
  it("accepts the documented response", () => {
    assert.deepEqual(parseModuleList({ modules: [SBOM] }), [SBOM]);
  });

  it("ignores unknown keys, malformed entries, extra fields and duplicates", () => {
    const body = { modules: [
      { ...SBOM, internal: "x" }, SBOM, { key: "vex", name: "VEX", description: "d", version: "1.0.0" },
      { key: "sbom" }, null, "sbom", { ...SBOM, key: "SBOM" }, { ...SBOM, name: " " },
    ] };
    assert.deepEqual(parseModuleList(body), [SBOM]);
  });

  it("returns nothing for any other shape", () => {
    for (const body of [null, undefined, [], {}, { modules: "sbom" }, { modules: {} }, "x", 3]) {
      assert.deepEqual(parseModuleList(body), [], JSON.stringify(body));
    }
  });

  it("knows the optional modules of this release", () => {
    // Phase 2A (2A.4): "sbom-vulnerabilities" is registered after "sbom" and needs it enabled on the backend.
    // Phase 2B: "sbom-vex" needs both of them. Phase 3: "container-scanning" needs "sbom" and "sbom-vulnerabilities".
    // 2026-12-11: "ai-assistant" is independent of the others.
    assert.deepEqual([...KNOWN_MODULE_KEYS], ["sbom", "sbom-vulnerabilities", "sbom-vex", "container-scanning", "ai-assistant", "notifications"]);
    assert.deepEqual([...enabledModuleKeys(parseModuleList({ modules: [SBOM] }))], ["sbom"]);
  });
});

describe("module-gated navigation", () => {
  it("items without a module are always available", () => {
    assert.equal(isItemAvailable({}, NO_MODULES), true);
    assert.equal(isItemAvailable({ module: "sbom" }, NO_MODULES), false);
    assert.equal(isItemAvailable({ module: "sbom" }, new Set<ModuleKey>(["sbom"])), true);
  });

  it("a navigation without module items is returned unchanged (same objects)", () => {
    const out = filterGroupsForModules(groups, NO_MODULES);
    assert.deepEqual(out, groups);
    out.forEach((g, i) => assert.equal(g, groups[i]));
    assert.deepEqual(filterGroupsForModules(groups, new Set<ModuleKey>(["sbom"])), groups);
  });

  it("disabled module items are hidden and emptied groups disappear", () => {
    const out = filterGroupsForModules(withModule, NO_MODULES);
    assert.deepEqual(out.map((g) => g.title), ["Main", "Organisation", "Platform", "Main+"]);
    assert.deepEqual(out[3].items.map((i) => i.key), ["assets"]);
  });

  it("enabled module items are shown", () => {
    const out = filterGroupsForModules(withModule, new Set<ModuleKey>(["sbom"]));
    assert.deepEqual(out, withModule);
  });

  it("role rules still apply first, for every role", () => {
    for (const role of ["super_admin", "admin", "analyst", "viewer", null]) {
      const roleOnly = filterGroupsForRole(groups, role);
      assert.deepEqual(filterGroupsForModules(roleOnly, NO_MODULES), roleOnly, String(role));
      assert.deepEqual(filterGroupsForModules(roleOnly, new Set<ModuleKey>(["sbom"])), roleOnly, String(role));
    }
    // An enabled module never shows a page the role may not open (Super Admin: platform pages only).
    const superAdmin = filterGroupsForModules(filterGroupsForRole(withModule, "super_admin"), new Set<ModuleKey>(["sbom"]));
    assert.deepEqual(superAdmin.flatMap((g) => g.items.map((i) => i.key)), ["platform-overview"]);
  });

  it("discovery is needed only when some item belongs to a module", () => {
    assert.deepEqual(modulesInNavigation(groups), []);
    assert.deepEqual(modulesInNavigation(withModule), ["sbom"]);
  });
});

describe("no broken module navigation", () => {
  const navigation = readFileSync(new URL("../components/navigation/navigation.ts", import.meta.url), "utf8");
  const app = readFileSync(new URL("../App.tsx", import.meta.url), "utf8");
  const navBody = navigation.slice(navigation.indexOf("export const navigationGroups"));
  const moduleItems = [...navBody.matchAll(/\{\s*key:\s*"([^"]+)"[^}]*\bmodule:\s*"([^"]+)"/g)].map((m) => ({ key: m[1], module: m[2] }));

  it("every module navigation item names a known module and has a real page branch in App.tsx", () => {
    for (const { key, module } of moduleItems) {
      assert.ok((KNOWN_MODULE_KEYS as readonly string[]).includes(module), `${key}: unknown module ${module}`);
      assert.match(app, new RegExp(`currentPage === "${key}"`), `${key}: no page component (would fall back to PlaceholderPage)`);
    }
  });

  it("the module pages are exactly the SBOM pages (4A, 5C.3, 2A.4, 2B) and the Phase 3 container pages, all gated by their module", () => {
    // 2026-12-10 navigation redesign: the SBOM vulnerability and VEX pages sit under Vulnerability Management,
    // the other SBOM pages under Software Supply Chain (same pages, same modules).
    assert.deepEqual(moduleItems, [
      { key: "sbom-vulnerabilities", module: "sbom-vulnerabilities" }, { key: "sbom-vex", module: "sbom-vex" },
      ...["sbom-overview", "sbom-documents", "sbom-components", "sbom-dependencies", "sbom-inventory"].map((k) => ({ key: k, module: "sbom" })),
      { key: "container-images", module: "container-scanning" }, { key: "container-registries", module: "container-scanning" },
      { key: "notification-channels", module: "notifications" },      // 2026-12-12, Organisation group
    ]);
    // App.tsx renders a module page only after discovery reports its module enabled, before any page branch.
    const gate = app.indexOf('moduleGate(pageModule, modules.enabled, modules.status) !== "render"');
    assert.ok(gate > 0, "module gate missing in App.tsx");
    for (const { key } of moduleItems) assert.ok(app.indexOf(`currentPage === "${key}"`) > gate, `${key} rendered before the module gate`);
    assert.match(app, /modules\.status === "loading" \? <LoadingState>/);
    // 2026-12-10: a failed discovery shows an error with Retry, never "not enabled".
    assert.match(app, /modules\.status === "error" \? \(\s*<ErrorState title="Could not check which modules are enabled"/);
    assert.match(app, /onRetry=\{modules\.retry\}/);
  });

  it("the sidebar filters by role and by enabled modules; the app provides module discovery", () => {
    const sidebar = readFileSync(new URL("../components/layout/Sidebar.tsx", import.meta.url), "utf8");
    assert.match(sidebar, /navigationForRole\(user\?\.role, enabled\)/);
    assert.match(navigation, /filterGroupsForModules\(filterGroupsForRole\(navigationGroups, role\), enabledModules\)/);
    assert.match(app, /<ModulesProvider>\s*<Shell \/>\s*<\/ModulesProvider>/);
  });
});

describe("module page gate (2026-12-10: discovery failure is not 'not enabled')", () => {
  const on = enabledModuleKeys([{ key: "sbom", name: "SBOM", description: "d", version: "1" }]);
  it("core pages and enabled modules always render", () => {
    for (const status of ["idle", "loading", "ready", "error"] as const) {
      assert.equal(moduleGate(undefined, NO_MODULES, status), "render");
      assert.equal(moduleGate("sbom", on, status), "render");
    }
  });
  it("a disabled module waits while loading, reports a failed check as an error, and only then says not enabled", () => {
    assert.equal(moduleGate("container-scanning", on, "loading"), "loading");
    assert.equal(moduleGate("container-scanning", NO_MODULES, "error"), "error");
    assert.equal(moduleGate("container-scanning", on, "ready"), "not-enabled");
    assert.equal(moduleGate("sbom", NO_MODULES, "idle"), "not-enabled");
  });
});
