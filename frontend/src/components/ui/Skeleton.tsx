/**
 * Loading placeholders shaped like the content they stand in for. The pulse
 * is a CSS animation that stops under prefers-reduced-motion (index.css).
 * The wrapper announces "Loading" once; the blocks themselves are hidden
 * from assistive technology.
 */
import type { ReactNode } from "react";

interface SkeletonProps {
  className?: string;
}

export function Skeleton({ className = "" }: SkeletonProps) {
  return <span aria-hidden="true" className={`skeleton block rounded-md bg-surface-raised ${className}`} />;
}

interface SkeletonBlockProps {
  /** Screen-reader text. */
  label?: string;
  className?: string;
  children?: ReactNode;
}

/** Announces loading once and renders the given skeleton shapes. */
export function SkeletonBlock({ label = "Loading", className = "", children }: SkeletonBlockProps) {
  return (
    <div role="status" aria-live="polite" className={className}>
      <span className="sr-only">{label}…</span>
      {children}
    </div>
  );
}

export function SkeletonRows({ rows = 5, label, className = "" }: { rows?: number; label?: string; className?: string }) {
  return (
    <SkeletonBlock label={label} className={`space-y-3 px-5 py-4 ${className}`}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex items-center gap-3">
          <Skeleton className="h-3 w-1/3" />
          <Skeleton className="h-3 flex-1" />
          <Skeleton className="h-3 w-12" />
        </div>
      ))}
    </SkeletonBlock>
  );
}

export function SkeletonChart({ label, className = "h-64" }: { label?: string; className?: string }) {
  const heights = [40, 65, 30, 80, 55, 70, 45, 90, 60, 35, 75, 50];
  return (
    <SkeletonBlock label={label} className={`flex items-end gap-2 px-5 py-4 ${className}`}>
      {heights.map((h, i) => (
        <span key={i} aria-hidden="true" className="skeleton flex-1 rounded-t bg-surface-raised" style={{ height: `${h}%` }} />
      ))}
    </SkeletonBlock>
  );
}
