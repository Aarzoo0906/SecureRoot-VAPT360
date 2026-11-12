import { Bell, LogOut, Menu, Search, UserCircle2 } from "lucide-react";
import { useAuth } from "../../hooks/useAuth";
import type { HealthState } from "../../hooks/useBackendHealth";
import { ProjectSwitcher } from "../project/ProjectSwitcher";
import { BackendStatus } from "./BackendStatus";

interface TopbarProps {
  title: string;
  breadcrumbs: string[];
  onOpenMobileNav: () => void;
  health: { state: HealthState; checkedAt: Date | null; refresh: () => void };
}

/**
 * Search, notifications and the user menu are interface placeholders.
 * They are disabled until authentication (Day 4) and notifications exist.
 */
export function Topbar({ title, breadcrumbs, onOpenMobileNav, health }: TopbarProps) {
  const { user, logout } = useAuth();
  return (
    <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-border bg-surface-base/90 px-4 backdrop-blur sm:px-6">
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

      {/* Search placeholder */}
      <label className="hidden items-center gap-2 rounded-lg border border-border bg-surface-card px-3 py-1.5 text-xs text-text-dim md:flex md:w-64">
        <Search className="h-4 w-4" aria-hidden="true" />
        <input
          type="search"
          placeholder="Search (coming soon)"
          disabled
          aria-label="Search platform (not yet available)"
          className="w-full bg-transparent text-sm text-text-main placeholder:text-text-dim focus:outline-none disabled:cursor-not-allowed"
        />
      </label>

      {/* Current project (Day 15 foundation; project-scoped pages read it) */}
      <ProjectSwitcher />

      <BackendStatus
        state={health.state}
        checkedAt={health.checkedAt}
        onRefresh={health.refresh}
      />

      {/* Notification placeholder */}
      <button
        type="button"
        disabled
        title="Notifications are not available yet"
        aria-label="Notifications (not yet available)"
        className="rounded-lg p-2 text-text-muted hover:bg-surface-raised hover:text-text-main disabled:cursor-not-allowed disabled:opacity-60"
      >
        <Bell className="h-5 w-5" aria-hidden="true" />
      </button>

      {/* Signed-in user and sign-out */}
      <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-card px-2 py-1.5 text-left">
        <UserCircle2 className="h-6 w-6 text-text-dim" aria-hidden="true" />
        <span className="hidden sm:block">
          <span className="block max-w-[12rem] truncate text-xs font-medium leading-tight text-text-main">
            {user?.full_name ?? "Signed in"}
          </span>
          <span className="block text-[11px] capitalize leading-tight text-text-dim">{user?.role ?? ""}</span>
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
