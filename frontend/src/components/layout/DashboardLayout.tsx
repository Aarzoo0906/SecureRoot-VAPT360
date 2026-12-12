import { useEffect, useState, type ReactNode } from "react";
import { parseCollapsed, SIDEBAR_COLLAPSED_STORAGE_KEY } from "../../utils/sidebarState";
import type { PageKey } from "../../types";
import { findNavItem } from "../navigation/navigation";
import { useBackendHealth } from "../../hooks/useBackendHealth";
import { useWorkerStatus } from "../../hooks/useWorkerStatus";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import { WorkerStatusBanner } from "./WorkerStatusBanner";

interface DashboardLayoutProps {
  currentPage: PageKey;
  onNavigate: (page: PageKey) => void;
  children: ReactNode;
}

/** Application shell: sidebar + topbar + scrollable content area. */
export function DashboardLayout({ currentPage, onNavigate, children }: DashboardLayoutProps) {
  // The desktop rail choice is remembered between visits (utils/sidebarState.ts).
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return parseCollapsed(window.localStorage.getItem(SIDEBAR_COLLAPSED_STORAGE_KEY));
    } catch {
      return false;
    }
  });
  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_COLLAPSED_STORAGE_KEY, String(collapsed));
    } catch {
      /* storage unavailable: the choice lasts for this page load only */
    }
  }, [collapsed]);
  const [mobileOpen, setMobileOpen] = useState(false);
  const health = useBackendHealth();
  const worker = useWorkerStatus();

  const navItem = findNavItem(currentPage);
  const title = navItem?.label ?? "Dashboard";
  const breadcrumbs =
    currentPage === "dashboard" ? ["AutoInspect", "Dashboard"] : ["AutoInspect", title];

  return (
    <div className="flex min-h-screen bg-surface-base">
      <Sidebar
        currentPage={currentPage}
        onNavigate={onNavigate}
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed((value) => !value)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          title={title}
          breadcrumbs={breadcrumbs}
          onOpenMobileNav={() => setMobileOpen(true)}
          health={health}
        />
        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto w-full max-w-[1400px]">
            <WorkerStatusBanner view={worker.view} onRefresh={worker.refresh} />
            {children}
          </div>
        </main>
        <footer className="border-t border-border px-6 py-3 text-[11px] text-text-dim">
          AutoInspect by SecureRoot v0.1.0 (development) · SecureRoot Risk Advisory LLP
        </footer>
      </div>
    </div>
  );
}
