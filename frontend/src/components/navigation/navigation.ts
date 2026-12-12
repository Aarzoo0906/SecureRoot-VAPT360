import {
  Activity,
  BellRing,
  Boxes,
  Briefcase,
  Bug,
  Building2,
  Container,
  Crosshair,
  Server,
  ClipboardList,
  Gauge,
  FileText,
  FolderKanban,
  Globe,
  History,
  LayoutDashboard,
  Network,
  Package,
  Layers,
  PackageSearch,
  Files,
  GitFork,
  Plug,
  Radar,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  UserCog,
  Users,
  type LucideIcon,
} from "lucide-react";
import type { PageKey } from "../../types";
import { filterGroupsForModules, NO_MODULES, type EnabledModules, type ModuleKey } from "../../utils/modules";
import { filterGroupsForRole } from "../../utils/roles";

export interface NavItem {
  key: PageKey;
  label: string;
  icon: LucideIcon;
  /**
   * Optional feature module this page belongs to (utils/modules.ts). The item
   * is shown only while the backend reports the module as enabled. Add it
   * only together with the page itself: never list a module page that does
   * not exist yet.
   */
  module?: ModuleKey;
}

export interface NavGroup {
  /** Shown on the group's dropdown header (and on single-item groups, which render as a plain link). */
  icon: LucideIcon;
  title: string;
  items: NavItem[];
}

/**
 * Single source of truth for the sidebar and page titles. Every group is
 * listed here; `navigationForRole` decides what a given role sees (rules in
 * utils/roles.ts): Super Admin → only "Platform"; Organisation Admin → the
 * tenant groups plus "Organisation"; analysts and viewers → tenant groups.
 *
 * 2026-12-10 redesign: the same pages and labels, regrouped by workflow into
 * collapsible groups (Sidebar.tsx). A group with one visible item is drawn as
 * a plain link. Keep `icon` before `title` in each group, and `items` last:
 * the role tests read this file as source text and parse the title followed
 * directly by the items list.
 */
export const navigationGroups: NavGroup[] = [
  {
    icon: LayoutDashboard,
    title: "Overview",
    items: [{ key: "dashboard", label: "Dashboard", icon: LayoutDashboard }],
  },
  {
    icon: Briefcase,
    title: "Engagements",
    items: [
      { key: "clients", label: "Clients", icon: Users },
      { key: "projects", label: "Projects", icon: FolderKanban },
      { key: "assets", label: "Assets", icon: Boxes },
      { key: "authorizations", label: "Authorizations", icon: ScrollText },
    ],
  },
  {
    icon: Crosshair,
    title: "Security Assessment",
    items: [
      { key: "web-security", label: "Web Security", icon: Globe },
      { key: "api-security", label: "API Security", icon: Plug },
      { key: "mobile-security", label: "Mobile Security", icon: Smartphone },
      { key: "network-security", label: "Network Security", icon: Network },
    ],
  },
  {
    icon: Radar,
    title: "Scanning Operations",
    items: [
      { key: "scan-center", label: "Scan Center", icon: Radar },
      { key: "scan-history", label: "Scan History", icon: History },
    ],
  },
  {
    icon: ShieldAlert,
    title: "Vulnerability Management",
    items: [
      { key: "vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
      // Phase 2A: project vulnerability analysis; shown only while the backend reports "sbom-vulnerabilities".
      { key: "sbom-vulnerabilities", label: "SBOM Vulnerabilities", icon: Bug, module: "sbom-vulnerabilities" },
      // Phase 2B: VEX documents, statements and analyst review; shown only while the backend reports "sbom-vex".
      { key: "sbom-vex", label: "VEX", icon: ShieldCheck, module: "sbom-vex" },
    ],
  },
  {
    // Optional module (2026-11-27): every item is hidden unless GET /api/v1/modules lists "sbom".
    icon: PackageSearch,
    title: "Software Supply Chain",
    items: [
      { key: "sbom-overview", label: "SBOM Overview", icon: PackageSearch, module: "sbom" },
      { key: "sbom-documents", label: "SBOM Documents", icon: Files, module: "sbom" },
      { key: "sbom-components", label: "SBOM Components", icon: Package, module: "sbom" },
      { key: "sbom-dependencies", label: "SBOM Dependencies", icon: GitFork, module: "sbom" },
      // Project-wide inventory (checkpoint 5C.3): one row per component version across the project's SBOMs.
      { key: "sbom-inventory", label: "Component Inventory", icon: Layers, module: "sbom" },
    ],
  },
  {
    // Phase 3 optional module: hidden unless GET /api/v1/modules lists "container-scanning".
    icon: Container,
    title: "Container Security",
    items: [
      { key: "container-images", label: "Container Images", icon: Container, module: "container-scanning" },
      { key: "container-registries", label: "Registries", icon: Server, module: "container-scanning" },
    ],
  },
  {
    icon: FileText,
    title: "Reporting",
    items: [{ key: "reports", label: "Reports", icon: FileText }],
  },
  {
    icon: Building2,
    title: "Organisation",
    items: [
      { key: "organization-profile", label: "Organisation Profile", icon: Building2 },
      { key: "organization-users", label: "Team Members", icon: UserCog },
      { key: "audit-activity", label: "Audit Activity", icon: ClipboardList },
      // Optional module (2026-12-12): hidden unless GET /api/v1/modules lists "notifications".
      { key: "notification-channels", label: "Notifications", icon: BellRing, module: "notifications" },
    ],
  },
  {
    icon: Settings,
    title: "Administration",
    items: [{ key: "settings", label: "Settings", icon: Settings }],
  },
  {
    icon: Gauge,
    title: "Platform",
    items: [
      { key: "platform-overview", label: "Platform Overview", icon: Gauge },
      { key: "platform-organizations", label: "Organisations", icon: Building2 },
      { key: "platform-audit", label: "Platform Audit", icon: ClipboardList },
      { key: "system-health", label: "System Health", icon: Activity },
    ],
  },
];

/**
 * The groups a role may see in the sidebar (empty when signed out). Items of
 * optional modules additionally need their module enabled (none by default).
 */
export const navigationForRole = (role: string | null | undefined, enabledModules: EnabledModules = NO_MODULES): NavGroup[] =>
  filterGroupsForModules(filterGroupsForRole(navigationGroups, role), enabledModules);

export const findNavItem = (key: PageKey): NavItem | undefined =>
  navigationGroups.flatMap((group) => group.items).find((item) => item.key === key);

/** The optional module a page belongs to (undefined for core pages). */
export const moduleForPage = (key: PageKey): ModuleKey | undefined => findNavItem(key)?.module;
