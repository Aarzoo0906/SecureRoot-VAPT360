import { ChevronLeft, ChevronRight } from "lucide-react";
import { pageWindow } from "../../utils/pagination";
import { Button } from "./Button";

interface PaginationProps {
  total: number;
  limit: number;
  offset: number;
  onOffsetChange: (offset: number) => void;
  /** Noun for the summary, e.g. "findings" → "Showing 1–25 of 80 findings". */
  noun?: string;
  className?: string;
}

/** Offset pagination footer matching the backend's `{items,total,limit,offset}` pages. */
export function Pagination({ total, limit, offset, onOffsetChange, noun, className = "" }: PaginationProps) {
  if (total <= 0) return null;
  const w = pageWindow(total, limit, offset);
  return (
    <nav aria-label="Pagination" className={`flex flex-col gap-2 border-t border-border px-5 py-3 text-xs text-text-muted sm:flex-row sm:items-center sm:justify-between ${className}`}>
      <span aria-live="polite">
        Showing {w.from}–{w.to} of {total}{noun ? ` ${noun}` : ""}
        <span className="hidden sm:inline"> · page {w.page} of {w.pages}</span>
      </span>
      <div className="flex items-center gap-2">
        <Button size="sm" variant="ghost" disabled={!w.hasPrevious} onClick={() => onOffsetChange(w.previousOffset)}
                aria-label="Previous page" icon={<ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />}>
          Previous
        </Button>
        <Button size="sm" variant="ghost" disabled={!w.hasNext} onClick={() => onOffsetChange(w.nextOffset)} aria-label="Next page">
          Next <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Button>
      </div>
    </nav>
  );
}
