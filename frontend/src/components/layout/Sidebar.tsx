import { ChevronsLeft, ChevronsRight, ShieldCheck, X } from "lucide-react";
import type { PageKey } from "../../types";
import { useAuth } from "../../hooks/useAuth";
import { useModules } from "../../hooks/useModules";
import { navigationForRole } from "../navigation/navigation";

interface SidebarProps {
  currentPage: PageKey;
  onNavigate: (page: PageKey) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({
  currentPage,
  onNavigate,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const width = collapsed ? "lg:w-[72px]" : "lg:w-64";
  // Role-based groups (utils/roles.ts); the backend enforces access again.
  // Optional-module items appear only while their module is enabled (utils/modules.ts).
  const { user } = useAuth();
  const { enabled } = useModules();
  const groups = navigationForRole(user?.role, enabled);

  return (
    <>
      {/* Mobile backdrop */}
      {mobileOpen && (
        <button
          type="button"
          aria-label="Close navigation"
          onClick={onCloseMobile}
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
        />
      )}

      <aside
        aria-label="Primary navigation"
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-border bg-surface-sidebar transition-transform duration-200 lg:static lg:translate-x-0 ${width} ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {/* Branding */}
        <div className="flex h-16 items-center gap-3 border-b border-border px-4">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary ring-1 ring-inset ring-primary/40">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold leading-tight text-text-main">
                SecureRoot VAPT360
              </p>
              <p className="truncate text-[11px] leading-tight text-text-muted">
                Vulnerability Management Platform
              </p>
            </div>
          )}
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className="ml-auto rounded-md p-1 text-text-muted hover:bg-surface-raised hover:text-text-main lg:hidden"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        {/* Navigation groups */}
        <nav className="flex-1 overflow-y-auto px-3 py-4">
          {groups.map((group) => (
            <div key={group.title} className="mb-5">
              {!collapsed && (
                <p className="mb-2 px-2 text-[11px] font-semibold uppercase tracking-wider text-text-dim">
                  {group.title}
                </p>
              )}
              <ul className="space-y-0.5">
                {group.items.map(({ key, label, icon: Icon }) => {
                  const active = key === currentPage;
                  return (
                    <li key={key}>
                      <button
                        type="button"
                        onClick={() => {
                          onNavigate(key);
                          onCloseMobile();
                        }}
                        title={collapsed ? label : undefined}
                        aria-current={active ? "page" : undefined}
                        className={`group flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-sm transition-colors ${
                          active
                            ? "bg-primary/15 text-white ring-1 ring-inset ring-primary/40"
                            : "text-text-muted hover:bg-surface-raised hover:text-text-main"
                        } ${collapsed ? "lg:justify-center" : ""}`}
                      >
                        <Icon
                          className={`h-[18px] w-[18px] shrink-0 ${
                            active ? "text-primary" : "text-text-dim group-hover:text-text-muted"
                          }`}
                          aria-hidden="true"
                        />
                        <span className={collapsed ? "lg:hidden" : ""}>{label}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        {/* Collapse control (desktop only) */}
        <div className="hidden border-t border-border p-3 lg:block">
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="flex w-full items-center justify-center gap-2 rounded-lg px-2 py-2 text-xs text-text-muted hover:bg-surface-raised hover:text-text-main"
          >
            {collapsed ? (
              <ChevronsRight className="h-4 w-4" aria-hidden="true" />
            ) : (
              <>
                <ChevronsLeft className="h-4 w-4" aria-hidden="true" />
                Collapse
              </>
            )}
          </button>
        </div>
      </aside>
    </>
  );
}
