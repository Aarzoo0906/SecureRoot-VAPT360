/**
 * Sidebar group state (2026-12-10 navigation redesign).
 *
 * Pure logic so it runs under `node --test`; Sidebar.tsx and DashboardLayout.tsx
 * only add React state and localStorage on top. Rules:
 *  - the group that contains the current page opens itself when you navigate
 *    to one of its pages (you may still close it; its header then shows that
 *    it holds the current page);
 *  - every group otherwise keeps the open/closed choice the user last made;
 *  - with no saved choice, only the active group is open (a compact default);
 *  - stored values are validated: unknown titles and malformed JSON are ignored.
 */

export const SIDEBAR_GROUPS_STORAGE_KEY = "vapt360.sidebar.openGroups";
export const SIDEBAR_COLLAPSED_STORAGE_KEY = "vapt360.sidebar.collapsed";

interface GroupLike {
  title: string;
  items: ReadonlyArray<{ key: string }>;
}

/** The title of the group that lists `page`, or undefined (e.g. a page outside the sidebar). */
export function groupTitleForPage(groups: readonly GroupLike[], page: string): string | undefined {
  return groups.find((g) => g.items.some((item) => item.key === page))?.title;
}

/** A group with a single item is shown as a plain link instead of a dropdown. */
export const isSingleItemGroup = (group: GroupLike): boolean => group.items.length === 1;

/** Parse the stored list of open group titles; anything that is not a list of strings counts as "no choice saved". */
export function parseOpenGroups(raw: string | null | undefined): string[] | null {
  if (!raw) return null;
  try {
    const value: unknown = JSON.parse(raw);
    if (!Array.isArray(value) || !value.every((v) => typeof v === "string")) return null;
    return [...new Set(value as string[])];
  } catch {
    return null;
  }
}

export const serializeOpenGroups = (open: ReadonlySet<string>): string => JSON.stringify([...open].sort());

/**
 * Which groups are open: the saved choice (only titles that still exist), else
 * none, plus always the group of the current page.
 */
export function resolveOpenGroups(groups: readonly GroupLike[], currentPage: string, saved: readonly string[] | null): Set<string> {
  const titles = new Set(groups.map((g) => g.title));
  const open = new Set((saved ?? []).filter((t) => titles.has(t)));
  const active = groupTitleForPage(groups, currentPage);
  if (active) open.add(active);
  return open;
}

/** Open or close one group (the user's explicit choice; the active group may be closed too). */
export function toggleGroup(open: ReadonlySet<string>, title: string): Set<string> {
  const next = new Set(open);
  if (next.has(title)) next.delete(title);
  else next.add(title);
  return next;
}

/** After navigation: the new page's group opens; nothing else changes. Returns the same set when already open. */
export function openGroupOfPage(groups: readonly GroupLike[], open: ReadonlySet<string>, page: string): ReadonlySet<string> {
  const title = groupTitleForPage(groups, page);
  if (!title || open.has(title)) return open;
  return new Set([...open, title]);
}

/** Stored "collapsed sidebar" flag: only the exact string "true" collapses it. */
export const parseCollapsed = (raw: string | null | undefined): boolean => raw === "true";

/** A stable DOM id for a group's item list (aria-controls target). */
export const groupListId = (title: string): string =>
  `sidebar-group-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;
