import { LogOut, Menu, UserCircle2 } from "lucide-react";
import { useAuth } from "../../hooks/useAuth";
import { isReadOnlyRole } from "../../utils/permissions";
import { roleLabel } from "../../utils/roles";
import type { HealthState } from "../../hooks/useBackendHealth";
import { ProjectSwitcher } from "../project/ProjectSwitcher";
import { ReadOnlyBadge } from "../ui/ReadOnlyBadge";
import { BackendStatus } from "./BackendStatus";
import { GlobalSearch } from "./GlobalSearch";
import { NotificationsMenu } from "./NotificationsMenu";

interface TopbarProps {
  title: string;
  breadcrumbs: string[];
  onOpenMobileNav: () => void;
  health: { state: HealthState; checkedAt: Date | null; refresh: () => void };
}

/**
 * Top bar: breadcrumbs, global search, project switcher, API health,
 * notifications and the signed-in user. Search and notifications are scoped
 * to the caller's projects and role by the server (final sprint Day 1).
 */
export function Topbar({ title, breadcrumbs, onOpenMobileNav, health }: TopbarProps) {
  const { user, logout } = useAuth();
  // The platform operator has no tenant data: tenant widgets would only 403.
  const tenantUser = user?.role !== "super_admin";
  return (
    <header className="sticky top-0 z-20 flex h-16 items-center gap-1.5 border-b border-border bg-surface-base/90 px-3 backdrop-blur sm:gap-3 sm:px-6">
      <button
        type="button"
        onClick={onOpenMobileNav}
        aria-label="Open navigation"
        className="rounded-lg p-2 text-text-muted hover:bg-surface-raised hover:text-text-main lg:hidden"
      >
        <Menu className="h-5 w-5" aria-hidden="true" />
      </button>

      <div className="min-w-0 flex-1">
        <nav aria-label="Breadcrumb" className="hidden text-[11px] text-text-dim sm:block">
          <ol className="flex items-center gap-1">
            {breadcrumbs.map((crumb, index) => (
              <li key={crumb} className="flex items-center gap-1">
                {index > 0 && <span aria-hidden="true">/</span>}
                <span className={index === breadcrumbs.length - 1 ? "text-text-muted" : ""}>
                  {crumb}
                </span>
              </li>
            ))}
          </ol>
        </nav>
        <h1 className="truncate text-base font-semibold text-text-main">{title}</h1>
      </div>

      {/* Global search: scoped and role-gated by the server */}
      {tenantUser && <GlobalSearch />}

      {/* Viewers: every tenant page is read-only for them (utils/permissions.ts) */}
      {isReadOnlyRole(user?.role) && <ReadOnlyBadge />}

      {/* Current project (Day 15 foundation; project-scoped pages read it) */}
      {tenantUser && <ProjectSwitcher />}

      {/* API health: hidden on the narrowest screens to keep the bar on one line */}
      <div className="hidden sm:block">
        <BackendStatus
          state={health.state}
          checkedAt={health.checkedAt}
          onRefresh={health.refresh}
        />
      </div>

      {/* Notifications: finished scans and new critical/high findings in your projects */}
      {tenantUser && <NotificationsMenu />}

      {/* Signed-in user and sign-out */}
      <div className="flex shrink-0 items-center gap-1.5 rounded-lg border border-border bg-surface-card px-1.5 py-1.5 text-left sm:gap-2 sm:px-2">
        <UserCircle2 className="hidden h-6 w-6 text-text-dim min-[400px]:block" aria-hidden="true" />
        <span className="hidden sm:block">
          <span className="block max-w-[12rem] truncate text-xs font-medium leading-tight text-text-main">
            {user?.full_name ?? "Signed in"}
          </span>
          <span className="block text-[11px] leading-tight text-text-dim">{user ? roleLabel(user.role) : ""}</span>
        </span>
        <button
          type="button"
          onClick={() => {
            logout();
            window.location.hash = "#/"; // back to the public landing page
          }}
          title="Sign out"
          aria-label="Sign out"
          className="rounded-md p-1 text-text-muted hover:bg-surface-raised hover:text-text-main"
        >
          <LogOut className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}
