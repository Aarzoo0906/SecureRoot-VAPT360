/**
 * Pure logic for the top-bar search and notifications (testable without a
 * browser). "Read" state for notifications is a per-browser convenience
 * (last-read time); the server stores nothing, so storage failures are safe.
 */
import type { AppNotification, SearchHit, SearchKind } from "../services/search.ts";
import type { PageKey } from "../types";
import { buildHash } from "./routes.ts";

export const SEARCH_MIN_CHARS = 2;
export const SEARCH_DEBOUNCE_MS = 250;
export const NOTIFICATION_POLL_MS = 60_000;
const LAST_READ_KEY = "vapt360.notifications.lastRead";

export const searchKindLabel: Record<SearchKind, string> = { client: "Clients", project: "Projects", asset: "Assets", finding: "Findings" };
const kindPage: Record<SearchKind, PageKey> = { client: "clients", project: "projects", asset: "assets", finding: "vulnerabilities" };

export function searchHitRoute(hit: SearchHit): { page: PageKey; id: string } {
  return { page: kindPage[hit.kind], id: hit.id };
}

export function searchHitHash(hit: SearchHit): string {
  return buildHash(searchHitRoute(hit));
}

export function groupHits(hits: readonly SearchHit[]): { kind: SearchKind; label: string; hits: SearchHit[] }[] {
  return (["finding", "asset", "project", "client"] as SearchKind[])
    .map((kind) => ({ kind, label: searchKindLabel[kind], hits: hits.filter((h) => h.kind === kind) }))
    .filter((g) => g.hits.length > 0);
}

export const shouldSearch = (q: string): boolean => q.trim().length >= SEARCH_MIN_CHARS && q.trim().length <= 100;

export function notificationHash(n: AppNotification): string {
  return buildHash({ page: n.link_page as PageKey, id: n.link_id });
}

export function unreadCount(items: readonly AppNotification[], lastRead: string | null): number {
  if (!lastRead) return items.length;
  const t = new Date(lastRead).getTime();
  return items.filter((n) => new Date(n.occurred_at).getTime() > t).length;
}

export function readLastRead(storage: Pick<Storage, "getItem"> | null): string | null {
  try {
    const v = storage?.getItem(LAST_READ_KEY) ?? null;
    return v && !Number.isNaN(new Date(v).getTime()) ? v : null;
  } catch {
    return null;
  }
}

export function writeLastRead(storage: Pick<Storage, "setItem"> | null, when: string): void {
  try {
    storage?.setItem(LAST_READ_KEY, when);
  } catch {
    /* private mode or blocked storage: unread state simply resets */
  }
}

export const notificationTone: Record<AppNotification["severity"], string> = {
  info: "text-primary-fg", success: "text-success-fg", warning: "text-warning-fg", critical: "text-critical-fg",
};
