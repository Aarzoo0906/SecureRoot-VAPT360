/**
 * Notifications (final sprint Day 1): finished, failed, partial or cancelled
 * scans and newly seen critical/high findings in the caller's projects over
 * the last 7 days (server-computed and scoped). The badge polls once a
 * minute while the tab is visible; "Mark all read" stores a timestamp in this
 * browser only.
 *
 * Accessibility: the popover is a non-modal dialog. Opening it moves focus
 * into it (the heading), Escape or the bell closes it and returns focus to
 * the bell; it fits narrow screens.
 */
import { Bell, CheckCheck } from "lucide-react";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useProject } from "../../hooks/useProject";
import { ApiError } from "../../services/api";
import { listNotifications, notificationCount, type AppNotification } from "../../services/search";
import { formatDateTime } from "../../utils/findings";
import {
  NOTIFICATION_POLL_MS, notificationHash, notificationTone, readLastRead, unreadCount, writeLastRead,
} from "../../utils/topbar";

const storage = (): Storage | null => {
  try { return window.localStorage; } catch { return null; }
};

export function NotificationsMenu() {
  // A notification opens its own project (2026-11-26): select it before
  // navigating, so a scan job or finding never opens in the wrong project.
  const { select } = useProject();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<AppNotification[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [badge, setBadge] = useState(0);
  const [lastRead, setLastRead] = useState<string | null>(() => readLastRead(storage()));
  const box = useRef<HTMLDivElement>(null);
  const bell = useRef<HTMLButtonElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const titleId = useId();

  const refreshCount = useCallback(() => {
    if (document.visibilityState === "hidden") return;
    notificationCount(lastRead).then((r) => setBadge(r.unread)).catch(() => { /* badge is advisory */ });
  }, [lastRead]);

  useEffect(() => {
    refreshCount();
    const t = window.setInterval(refreshCount, NOTIFICATION_POLL_MS);
    document.addEventListener("visibilitychange", refreshCount);
    return () => { window.clearInterval(t); document.removeEventListener("visibilitychange", refreshCount); };
  }, [refreshCount]);

  const close = useCallback((returnFocus: boolean) => {
    setOpen(false);
    if (returnFocus) bell.current?.focus();
  }, []);

  // Move focus into the popover once per opening (not on every refetch).
  useEffect(() => {
    if (open) heading.current?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    listNotifications(controller.signal)
      .then((r) => { setItems(r.items); setError(null); setBadge(unreadCount(r.items, lastRead)); })
      .catch((err) => { if (!controller.signal.aborted) setError(err instanceof ApiError ? err.message : "Notifications could not be loaded"); });
    // Clicking elsewhere closes without stealing focus from what was clicked.
    const onDown = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) close(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { e.preventDefault(); close(true); } };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => { controller.abort(); document.removeEventListener("mousedown", onDown); document.removeEventListener("keydown", onKey); };
  }, [open, lastRead, close]);

  const markAllRead = () => {
    const now = new Date().toISOString();
    writeLastRead(storage(), now);
    setLastRead(now);
    setBadge(0);
  };

  return (
    <div ref={box} className="relative"
         onBlur={(e) => { if (open && box.current && e.relatedTarget && !box.current.contains(e.relatedTarget as Node)) close(false); }}>
      <button ref={bell} type="button" onClick={() => (open ? close(true) : setOpen(true))} aria-haspopup="dialog" aria-expanded={open}
              aria-label={badge ? `Notifications, ${badge} unread` : "Notifications"}
              className="relative rounded-lg p-2 text-text-muted hover:bg-surface-raised hover:text-text-main">
        <Bell className="h-5 w-5" aria-hidden="true" />
        {badge > 0 && (
          <span className="absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-critical px-1 text-[10px] font-semibold text-white">
            {badge > 9 ? "9+" : badge}
          </span>
        )}
      </button>
      {open && (
        <div role="dialog" aria-labelledby={titleId}
             className="popover-enter fixed inset-x-4 top-16 z-30 rounded-lg border border-border bg-surface-card shadow-card sm:absolute sm:inset-x-auto sm:right-0 sm:top-full sm:mt-1 sm:w-96 sm:max-w-[calc(100vw-2rem)]">
          <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
            <h2 ref={heading} id={titleId} tabIndex={-1} className="text-xs font-semibold text-text-main focus:outline-none">
              Notifications <span className="font-normal text-text-dim">· last 7 days</span>
            </h2>
            <button type="button" onClick={markAllRead} className="flex items-center gap-1 rounded px-1 text-[11px] text-primary hover:underline">
              <CheckCheck className="h-3.5 w-3.5" aria-hidden="true" /> Mark all read
            </button>
          </div>
          <div className="max-h-[min(24rem,70vh)] overflow-y-auto p-1">
            {error && <p role="alert" className="px-2 py-2 text-xs text-critical-fg">{error}</p>}
            {!error && !items && <p role="status" className="px-2 py-2 text-xs text-text-dim">Loading…</p>}
            {!error && items?.length === 0 && <p className="px-2 py-3 text-xs text-text-dim">Nothing in the last 7 days for your projects.</p>}
            {items && items.length > 0 && (
              <ul>
                {items.map((n) => {
                  const unread = !lastRead || new Date(n.occurred_at) > new Date(lastRead);
                  return (
                    <li key={n.id}>
                      <a href={notificationHash(n)} onClick={() => { if (n.project_id) select(n.project_id); close(false); }}
                         className="block rounded-md px-2 py-2 hover:bg-surface-raised">
                        <span className={`flex items-center gap-1.5 text-xs font-medium ${notificationTone[n.severity]}`}>
                          {unread && <><span className="h-1.5 w-1.5 shrink-0 rounded-full bg-primary" aria-hidden="true" /><span className="sr-only">Unread: </span></>}
                          {n.title}
                        </span>
                        <span className="block truncate text-[11px] text-text-muted">{n.detail}</span>
                        <span className="block text-[10px] text-text-dim">{formatDateTime(n.occurred_at)}</span>
                      </a>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
