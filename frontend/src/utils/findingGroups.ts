/**
 * "Group by CWE" for the current page of findings (2026-11-23). Pure, so it
 * runs under `node --test`. Grouping is client-side over the rows already
 * loaded; it does not fetch other pages.
 */

export const NO_CWE_KEY = "__none__";
export const NO_CWE_LABEL = "No CWE";

export interface CweGroup<T> {
  /** The CWE id, or NO_CWE_KEY for rows without one. */
  key: string;
  label: string;
  items: T[];
  count: number;
}

const cweNumber = (key: string): number => {
  const n = Number(key.replace(/^CWE-/i, ""));
  return Number.isFinite(n) ? n : Number.MAX_SAFE_INTEGER;
};

/**
 * Groups rows by `cwe_id` (null/blank → "No CWE"), keeping each group's rows
 * in their original order. Groups are ordered by size (largest first), then
 * by CWE number; "No CWE" always comes last.
 */
export function groupByCwe<T extends { cwe_id: string | null }>(items: readonly T[]): CweGroup<T>[] {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const raw = item.cwe_id?.trim();
    const key = raw ? raw.toUpperCase() : NO_CWE_KEY;
    const bucket = groups.get(key);
    if (bucket) bucket.push(item);
    else groups.set(key, [item]);
  }
  return [...groups.entries()]
    .map(([key, rows]) => ({ key, label: key === NO_CWE_KEY ? NO_CWE_LABEL : key, items: rows, count: rows.length }))
    .sort((a, b) => {
      if (a.key === NO_CWE_KEY) return b.key === NO_CWE_KEY ? 0 : 1;
      if (b.key === NO_CWE_KEY) return -1;
      return b.count - a.count || cweNumber(a.key) - cweNumber(b.key) || a.key.localeCompare(b.key);
    });
}

/** Toggle one group's collapsed state (immutable). */
export function toggleCollapsed(collapsed: ReadonlySet<string>, key: string): Set<string> {
  const next = new Set(collapsed);
  if (next.has(key)) next.delete(key);
  else next.add(key);
  return next;
}
