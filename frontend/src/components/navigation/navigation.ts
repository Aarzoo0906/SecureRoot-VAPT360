import {
  Activity,
  Boxes,
  Building2,
  ClipboardList,
  Gauge,
  FileText,
  FolderKanban,
  Globe,
  History,
  LayoutDashboard,
  Network,
  Plug,
  Radar,
  ScrollText,
  Settings,
  ShieldAlert,
  Smartphone,
  UserCog,
  Users,
  type LucideIcon,
} from "lucide-react";
import type { PageKey } from "../../types";
import { filterGroupsForRole } from "../../utils/roles";

export interface NavItem {
  key: PageKey;
  label: string;
  icon: LucideIcon;
}

export interface NavGroup {
  title: string;
  items: NavItem[];
}

/**
 * Single source of truth for the sidebar and page titles. Every group is
 * listed here; `navigationForRole` decides what a given role sees (rules in
 * utils/roles.ts): Super Admin → only "Platform"; Organisation Admin → the
 * tenant groups plus "Organisation"; analysts and viewers → tenant groups.
 */
export const navigationGroups: NavGroup[] = [
  {
    title: "Main",
    items: [
      { key: "dashboard", label: "Dashboard", icon: LayoutDashboard },
      { key: "clients", label: "Clients", icon: Users },
      { key: "projects", label: "Projects", icon: FolderKanban },
      { key: "assets", label: "Assets", icon: Boxes },
    ],
  },
  {
    title: "Security Assessment",
    items: [
      { key: "authorizations", label: "Authorizations", icon: ScrollText },
      { key: "scan-center", label: "Scan Center", icon: Radar },
      { key: "web-security", label: "Web Security", icon: Globe },
      { key: "api-security", label: "API Security", icon: Plug },
      { key: "mobile-security", label: "Mobile Security", icon: Smartphone },
      { key: "network-security", label: "Network Security", icon: Network },
    ],
  },
  {
    title: "Vulnerability Management",
    items: [
      { key: "vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
      { key: "scan-history", label: "Scan History", icon: History },
      { key: "reports", label: "Reports", icon: FileText },
    ],
  },
  {
    title: "Organisation",
    items: [
      { key: "organization-profile", label: "Organisation Profile", icon: Building2 },
      { key: "organization-users", label: "Team Members", icon: UserCog },
      { key: "audit-activity", label: "Audit Activity", icon: ClipboardList },
    ],
  },
  {
    title: "Administration",
    items: [{ key: "settings", label: "Settings", icon: Settings }],
  },
  {
    title: "Platform",
    items: [
      { key: "platform-overview", label: "Platform Overview", icon: Gauge },
      { key: "platform-organizations", label: "Organisations", icon: Building2 },
      { key: "platform-audit", label: "Platform Audit", icon: ClipboardList },
      { key: "system-health", label: "System Health", icon: Activity },
    ],
  },
];

/** The groups a role may see in the sidebar (empty when signed out). */
export const navigationForRole = (role: string | null | undefined): NavGroup[] =>
  filterGroupsForRole(navigationGroups, role);

export const findNavItem = (key: PageKey): NavItem | undefined =>
  navigationGroups.flatMap((group) => group.items).find((item) => item.key === key);
