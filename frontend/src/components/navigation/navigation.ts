import {
  Boxes,
  Cloud,
  CloudCog,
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
  Users,
  type LucideIcon,
} from "lucide-react";
import type { PageKey } from "../../types";

export interface NavItem {
  key: PageKey;
  label: string;
  icon: LucideIcon;
}

export interface NavGroup {
  title: string;
  items: NavItem[];
}

/** Single source of truth for the sidebar and page titles. */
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
      { key: "public-cloud", label: "Public Cloud", icon: Cloud },
      { key: "private-cloud", label: "Private Cloud", icon: CloudCog },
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
    title: "Administration",
    items: [{ key: "settings", label: "Settings", icon: Settings }],
  },
];

export const findNavItem = (key: PageKey): NavItem | undefined =>
  navigationGroups.flatMap((group) => group.items).find((item) => item.key === key);
