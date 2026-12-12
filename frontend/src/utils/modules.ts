/**
 * Optional feature modules (Phase 1, checkpoint 1). Pure logic so it runs
 * under `node --test`. Source of truth: backend/app/modules (discovery
 * endpoint GET /api/v1/modules, mounted only while a module is enabled).
 *
 * A navigation item may name the module it belongs to (`module`). Such an
 * item is shown only when the backend reports that module as enabled; items
 * without `module` are never affected, so the existing navigation and its
 * role rules (utils/roles.ts) are unchanged. Unknown or malformed modules
 * from the server are ignored (fail closed: hidden, never guessed).
 */

/** Every optional module the frontend knows about. */
/** "sbom-vulnerabilities" (Phase 2A) is only ever reported together with "sbom"; "sbom-vex" (Phase 2B) only with both. */
/** "container-scanning" (Phase 3) is only ever reported together with "sbom" and "sbom-vulnerabilities". */
/** "ai-assistant" (2026-12-11) is independent of the other modules; it adds controls to existing pages, no navigation. */
/** "notifications" (2026-12-12) is independent of the other modules; it adds one Organisation Admin page. */
export const KNOWN_MODULE_KEYS = ["sbom", "sbom-vulnerabilities", "sbom-vex", "container-scanning", "ai-assistant", "notifications"] as const;
export type ModuleKey = (typeof KNOWN_MODULE_KEYS)[number];

export interface ModuleInfo {
  key: ModuleKey;
  name: string;
  description: string;
  version: string;
}

export type EnabledModules = ReadonlySet<ModuleKey>;
export const NO_MODULES: EnabledModules = new Set<ModuleKey>();

const isKnownKey = (value: unknown): value is ModuleKey =>
  typeof value === "string" && (KNOWN_MODULE_KEYS as readonly string[]).includes(value);

const isText = (value: unknown): value is string => typeof value === "string" && value.trim().length > 0;

/** Keep only well-formed entries for modules this frontend knows; first entry per key wins. */
export function parseModuleList(body: unknown): ModuleInfo[] {
  const list = (body as { modules?: unknown } | null)?.modules;
  if (!Array.isArray(list)) return [];
  const seen = new Set<string>();
  const out: ModuleInfo[] = [];
  for (const raw of list) {
    const m = raw as Partial<Record<keyof ModuleInfo, unknown>> | null;
    if (!m || !isKnownKey(m.key) || !isText(m.name) || !isText(m.description) || !isText(m.version)) continue;
    if (seen.has(m.key)) continue;
    seen.add(m.key);
    out.push({ key: m.key, name: m.name, description: m.description, version: m.version });
  }
  return out;
}

export const enabledModuleKeys = (modules: readonly ModuleInfo[]): EnabledModules => new Set(modules.map((m) => m.key));

interface ModuleGated {
  module?: ModuleKey;
}

/** An item without a module is always available; a module item only while its module is enabled. */
export const isItemAvailable = (item: ModuleGated, enabled: EnabledModules): boolean =>
  item.module === undefined || enabled.has(item.module);

/** Hide items of disabled modules; groups left empty disappear. Groups without module items are returned unchanged. */
export function filterGroupsForModules<G extends { items: ReadonlyArray<ModuleGated> }>(
  groups: readonly G[], enabled: EnabledModules,
): G[] {
  return groups
    .map((g) => (g.items.every((item) => item.module === undefined)
      ? g
      : { ...g, items: g.items.filter((item) => isItemAvailable(item, enabled)) }))
    .filter((g) => g.items.length > 0);
}

/** Modules referenced by navigation items. Discovery is only requested when this is non-empty. */
export function modulesInNavigation(groups: ReadonlyArray<{ items: ReadonlyArray<ModuleGated> }>): ModuleKey[] {
  const keys = new Set<ModuleKey>();
  for (const g of groups) for (const item of g.items) if (item.module !== undefined) keys.add(item.module);
  return [...keys].sort();
}

/**
 * What a module page shows (2026-12-10 defect fix): discovery FAILING (backend unreachable, 5xx, timeout) is not
 * the same as the module being disabled (the documented 404 / a list without it). Before the fix a failure rendered
 * "This module is not enabled", which sent users looking for a configuration problem during an outage.
 */
export type ModuleGate = "render" | "loading" | "error" | "not-enabled";

export function moduleGate(pageModule: ModuleKey | undefined, enabled: EnabledModules,
                           status: "idle" | "loading" | "ready" | "error"): ModuleGate {
  if (pageModule === undefined || enabled.has(pageModule)) return "render";
  if (status === "loading") return "loading";
  if (status === "error") return "error";
  return "not-enabled";
}
