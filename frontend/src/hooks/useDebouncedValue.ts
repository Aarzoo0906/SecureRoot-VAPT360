/**
 * `value`, delayed until it has stopped changing for `delayMs` (default 300 ms).
 *
 *   const [search, setSearch] = useState("");
 *   const debounced = useDebouncedValue(search);          // send `debounced`, render `search`
 *
 * Each change restarts the timer and the previous timer is cleared, so only
 * the last value of a burst is ever returned and no stale value arrives
 * after a newer one; the pending timer is also cleared on unmount. Same
 * approach as components/layout/GlobalSearch.tsx (which also cancels its
 * request; here useResource keys do that for the caller).
 */
import { useEffect, useState } from "react";

export const DEFAULT_DEBOUNCE_MS = 300;

export function useDebouncedValue<T>(value: T, delayMs: number = DEFAULT_DEBOUNCE_MS): T {
  const [debounced, setDebounced] = useState(value);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, delayMs]);

  return debounced;
}
