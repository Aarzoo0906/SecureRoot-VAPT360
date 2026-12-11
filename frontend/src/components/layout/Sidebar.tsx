import { useEffect, useState, type KeyboardEvent } from "react";
import { ChevronDown, ChevronsLeft, ChevronsRight, ShieldCheck, X, type LucideIcon } from "lucide-react";
import type { PageKey } from "../../types";
import { useAuth } from "../../hooks/useAuth";
import { useModules } from "../../hooks/useModules";
import { navigationForRole, navigationGroups, type NavGroup, type NavItem } from "../navigation/navigation";
import {
  groupListId,
  groupTitleForPage,
  isSingleItemGroup,
  openGroupOfPage,
  parseOpenGroups,
  resolveOpenGroups,
  serializeOpenGroups,
  SIDEBAR_GROUPS_STORAGE_KEY,
  toggleGroup,
} from "../../utils/sidebarState";

interface SidebarProps {
  currentPage: PageKey;
  onNavigate: (page: PageKey) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const FOCUS_RING = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/60";

function readSavedGroups(): string[] | null {
  try {
    return parseOpenGroups(window.localStorage.getItem(SIDEBAR_GROUPS_STORAGE_KEY));
  } catch {
    return null; // storage unavailable (privacy mode): fall back to the compact default
  }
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

  // Open/closed dropdown groups: saved choice + the group of the current page (utils/sidebarState.ts).
  // Titles are resolved against every group, so a choice survives while module discovery is still loading.
  const [openGroups, setOpenGroups] = useState<ReadonlySet<string>>(
    () => resolveOpenGroups(navigationGroups, currentPage, readSavedGroups()),
  );
  // Navigating opens the new page's group: adjusted during render when the page changes
  // (React's pattern for state derived from a prop change; no extra effect pass).
  const [seenPage, setSeenPage] = useState(currentPage);
  if (seenPage !== currentPage) {
    setSeenPage(currentPage);
    setOpenGroups((open) => openGroupOfPage(navigationGroups, open, currentPage));
  }
  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_GROUPS_STORAGE_KEY, serializeOpenGroups(openGroups));
    } catch {
      /* storage unavailable: the choice lasts for this page load only */
    }
  }, [openGroups]);

  const activeGroup = groupTitleForPage(navigationGroups, currentPage);

  const go = (key: PageKey) => {
    onNavigate(key);
    onCloseMobile();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.key === "Escape" && mobileOpen) onCloseMobile();
  };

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
        onKeyDown={onKeyDown}
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-border bg-surface-sidebar transition-[transform,width] duration-200 motion-reduce:transition-none lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${width} ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {/* Branding */}
        <div className="flex h-16 shrink-0 items-center gap-3 border-b border-border px-4">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary ring-1 ring-inset ring-primary/40">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className={`min-w-0 ${collapsed ? "lg:hidden" : ""}`}>
            <p className="truncate text-sm font-semibold leading-tight text-text-main">SecureRoot VAPT360</p>
            <p className="truncate text-[11px] leading-tight text-text-muted">Vulnerability Management Platform</p>
          </div>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className={`ml-auto rounded-md p-1 text-text-muted hover:bg-surface-raised hover:text-text-main lg:hidden ${FOCUS_RING}`}
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <nav aria-label="Main" className="scrollbar-subtle min-h-0 flex-1 overflow-y-auto overscroll-contain px-3 py-3">
          {/* Full navigation: dropdown groups (always on mobile; on desktop unless the rail is collapsed). */}
          <ul className={`space-y-0.5 ${collapsed ? "lg:hidden" : ""}`}>
            {groups.map((group) =>
              isSingleItemGroup(group) ? (
                <li key={group.title}>
                  <ItemButton item={group.items[0]} active={group.items[0].key === currentPage} onSelect={go} />
                </li>
              ) : (
                <li key={group.title}>
                  <GroupSection
                    group={group}
                    open={openGroups.has(group.title)}
                    containsActive={activeGroup === group.title}
                    currentPage={currentPage}
                    onToggle={() => setOpenGroups((open) => toggleGroup(open, group.title))}
                    onSelect={go}
                  />
                </li>
              ),
            )}
          </ul>

          {/* Collapsed desktop rail: every page as an icon, groups separated by a rule. */}
          {collapsed && (
            <ul className="hidden lg:block" aria-label="Pages">
              {groups.map((group, index) => (
                <li key={group.title} className={index > 0 ? "mt-2 border-t border-border pt-2" : ""}>
                  <ul className="space-y-0.5">
                    {group.items.map((item) => (
                      <li key={item.key}>
                        <ItemButton item={item} active={item.key === currentPage} onSelect={go} iconOnly />
                      </li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          )}
        </nav>

        {/* Collapse control (desktop only) */}
        <div className="hidden shrink-0 border-t border-border p-3 lg:block">
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-pressed={collapsed}
            className={`flex w-full items-center justify-center gap-2 rounded-lg px-2 py-1.5 text-xs text-text-muted hover:bg-surface-raised hover:text-text-main ${FOCUS_RING}`}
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

interface GroupSectionProps {
  group: NavGroup;
  open: boolean;
  containsActive: boolean;
  currentPage: PageKey;
  onToggle: () => void;
  onSelect: (key: PageKey) => void;
}

/** A dropdown group: header button (aria-expanded) + an animated list of its pages. */
function GroupSection({ group, open, containsActive, currentPage, onToggle, onSelect }: GroupSectionProps) {
  const listId = groupListId(group.title);
  const Icon: LucideIcon = group.icon;
  return (
    <>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        aria-controls={listId}
        data-nav-group={group.title}
        className={`group flex w-full items-center gap-3 rounded-lg px-2.5 py-1.5 text-[13px] font-medium transition-colors ${FOCUS_RING} ${
          containsActive ? "text-text-main" : "text-text-muted hover:text-text-main"
        } hover:bg-surface-raised`}
      >
        <Icon
          className={`h-[18px] w-[18px] shrink-0 ${containsActive ? "text-primary" : "text-text-dim group-hover:text-text-muted"}`}
          aria-hidden="true"
        />
        <span className="min-w-0 flex-1 truncate text-left">{group.title}</span>
        {containsActive && !open && (
          <>
            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-primary" aria-hidden="true" />
            <span className="sr-only">(contains the current page)</span>
          </>
        )}
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-text-dim transition-transform duration-200 motion-reduce:transition-none ${open ? "" : "-rotate-90"}`}
          aria-hidden="true"
        />
      </button>
      {/* grid-rows 0fr → 1fr animates the height without measuring; `inert` keeps closed items out of the tab order. */}
      <div
        className={`grid transition-[grid-template-rows] duration-200 ease-out motion-reduce:transition-none ${
          open ? "grid-rows-[1fr]" : "grid-rows-[0fr]"
        }`}
      >
        <div inert={!open} className="min-h-0 overflow-hidden">
          <ul id={listId} className="ml-[21px] mt-0.5 space-y-0.5 border-l border-border pb-1 pl-2">
            {group.items.map((item) => (
              <li key={item.key}>
                <ItemButton item={item} active={item.key === currentPage} onSelect={onSelect} nested />
              </li>
            ))}
          </ul>
        </div>
      </div>
    </>
  );
}

interface ItemButtonProps {
  item: NavItem;
  active: boolean;
  onSelect: (key: PageKey) => void;
  /** Inside an open group: smaller icon, indented under the group's rule. */
  nested?: boolean;
  /** Collapsed rail: icon only, label as tooltip and accessible name. */
  iconOnly?: boolean;
}

function ItemButton({ item, active, onSelect, nested = false, iconOnly = false }: ItemButtonProps) {
  const { key, label, icon: Icon } = item;
  return (
    <button
      type="button"
      onClick={() => onSelect(key)}
      title={iconOnly ? label : undefined}
      aria-label={iconOnly ? label : undefined}
      aria-current={active ? "page" : undefined}
      className={`group relative flex w-full items-center rounded-lg text-[13px] transition-colors ${FOCUS_RING} ${
        iconOnly ? "justify-center px-2 py-2" : nested ? "gap-2.5 px-2.5 py-1.5" : "gap-3 px-2.5 py-1.5 font-medium"
      } ${
        active
          ? "bg-primary/15 text-white ring-1 ring-inset ring-primary/40"
          : "text-text-muted hover:bg-surface-raised hover:text-text-main"
      }`}
    >
      <Icon
        className={`${nested ? "h-4 w-4" : "h-[18px] w-[18px]"} shrink-0 ${
          active ? "text-primary" : "text-text-dim group-hover:text-text-muted"
        }`}
        aria-hidden="true"
      />
      {!iconOnly && <span className="min-w-0 truncate">{label}</span>}
    </button>
  );
}
