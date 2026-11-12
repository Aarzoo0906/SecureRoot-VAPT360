/** Offset/limit pagination arithmetic, matching the backend's `Page` shape. */

export interface PageWindow {
  /** 1-based index of the first row on this page, 0 when there are no rows. */
  from: number;
  /** 1-based index of the last row on this page. */
  to: number;
  /** 1-based current page number. */
  page: number;
  pages: number;
  hasPrevious: boolean;
  hasNext: boolean;
  previousOffset: number;
  nextOffset: number;
  lastOffset: number;
}

export function pageWindow(total: number, limit: number, offset: number): PageWindow {
  const safeLimit = Math.max(1, Math.floor(limit || 0));
  const safeTotal = Math.max(0, Math.floor(total || 0));
  const pages = Math.max(1, Math.ceil(safeTotal / safeLimit));
  const lastOffset = (pages - 1) * safeLimit;
  // An offset past the end (rows deleted meanwhile) snaps to the last page start.
  const safeOffset = Math.min(Math.max(0, Math.floor(offset || 0)), lastOffset);
  const page = Math.floor(safeOffset / safeLimit) + 1;
  return {
    from: safeTotal === 0 ? 0 : safeOffset + 1,
    to: Math.min(safeOffset + safeLimit, safeTotal),
    page,
    pages,
    hasPrevious: safeOffset > 0,
    hasNext: safeOffset + safeLimit < safeTotal,
    previousOffset: Math.max(0, safeOffset - safeLimit),
    nextOffset: Math.min(lastOffset, safeOffset + safeLimit),
    lastOffset,
  };
}
