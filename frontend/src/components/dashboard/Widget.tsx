/**
 * Dashboard widget shell: a card with a header and a body that renders the
 * four states of a `useResource` load the same way everywhere — skeleton
 * while loading, ErrorState with retry, honest EmptyState, or the content.
 * A 403 is shown as "not available for your role", not as an error.
 */
import { Lock } from "lucide-react";
import type { ReactNode } from "react";
import type { LoadState } from "../../hooks/useResource";
import { Card } from "../ui/Card";
import { EmptyState, ErrorState } from "../ui/States";
import { SkeletonRows } from "../ui/Skeleton";
import { isForbidden } from "./widgetState";

interface WidgetProps {
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  /** id of the heading, for aria-labelledby on inner regions. */
  id?: string;
}

export function Widget({ title, description, action, children, className = "", id }: WidgetProps) {
  return (
    <Card className={`dash-enter flex min-w-0 flex-col ${className}`}>
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={id} className="text-sm font-semibold text-text-main">{title}</h2>
          {description && <p className="mt-0.5 text-xs text-text-muted">{description}</p>}
        </div>
        {action}
      </header>
      <div className="flex min-w-0 flex-1 flex-col">{children}</div>
    </Card>
  );
}

export function RestrictedNote({ children = "Not available for your role. Scan and asset figures are visible to analysts and administrators." }: { children?: ReactNode }) {
  return (
    <EmptyState compact icon={<Lock className="h-5 w-5" aria-hidden="true" />} title="Not available for your role">
      {children}
    </EmptyState>
  );
}

interface WidgetBodyProps<T> {
  state: LoadState<T>;
  onRetry: () => void;
  children: (data: T) => ReactNode;
  isEmpty?: (data: T) => boolean;
  emptyTitle?: string;
  emptyText?: ReactNode;
  skeleton?: ReactNode;
  /** Label read to screen readers while loading. */
  loadingLabel?: string;
}

export function WidgetBody<T>({ state, onRetry, children, isEmpty, emptyTitle = "Nothing to show", emptyText, skeleton, loadingLabel }: WidgetBodyProps<T>) {
  if (state.kind === "loading") return <>{skeleton ?? <SkeletonRows label={loadingLabel} />}</>;
  if (state.kind === "error") {
    if (isForbidden(state)) return <RestrictedNote />;
    return <ErrorState compact title="Could not load this widget" message={state.message} onRetry={onRetry} />;
  }
  if (isEmpty?.(state.data)) return <EmptyState compact title={emptyTitle}>{emptyText}</EmptyState>;
  return <>{children(state.data)}</>;
}
