/**
 * The three non-data states every list and detail screen needs, plus a
 * helper that picks one from a `LoadState`. Extracted from the Findings
 * page's StateRow / ErrorRow so all screens look and behave the same.
 */
import { AlertTriangle, Inbox, Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import type { LoadState } from "../../hooks/useResource";
import { Button } from "./Button";

interface StateProps {
  title?: string;
  children?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  /** Tight variant for panels and table bodies. */
  compact?: boolean;
  className?: string;
}

function Centered({ title, children, icon, action, compact = false, className = "" }: StateProps) {
  return (
    <div className={`flex flex-col items-center justify-center gap-2 text-center ${compact ? "px-4 py-6" : "px-5 py-12"} ${className}`}>
      {icon && <div className="text-text-dim">{icon}</div>}
      {title && <p className="text-sm font-medium text-text-main">{title}</p>}
      {children && <div className="max-w-md text-sm text-text-muted">{children}</div>}
      {action && <div className="mt-1">{action}</div>}
    </div>
  );
}

export function LoadingState({ children = "Loading…", ...rest }: StateProps) {
  return (
    <div role="status" aria-live="polite">
      <Centered icon={<Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />} {...rest}>
        {children}
      </Centered>
    </div>
  );
}

export function EmptyState({ icon = <Inbox className="h-6 w-6" aria-hidden="true" />, ...rest }: StateProps) {
  return <Centered icon={icon} {...rest} />;
}

interface ErrorStateProps extends StateProps {
  message: string;
  onRetry?: () => void;
  /** Inline bar (the Findings page style) instead of a centred block. */
  inline?: boolean;
}

export function ErrorState({ message, onRetry, inline = false, title = "Something went wrong", ...rest }: ErrorStateProps) {
  if (inline) {
    return (
      <div role="alert" className="flex items-center justify-between gap-3 border-t border-critical/30 bg-critical/10 px-5 py-3 text-xs text-critical-fg">
        <span className="flex items-center gap-2"><AlertTriangle className="h-4 w-4" aria-hidden="true" />{message}</span>
        {onRetry && <Button size="sm" variant="ghost" onClick={onRetry}>Retry</Button>}
      </div>
    );
  }
  return (
    <div role="alert">
      <Centered
        icon={<AlertTriangle className="h-6 w-6 text-critical" aria-hidden="true" />}
        title={title}
        action={onRetry && <Button size="sm" onClick={onRetry}>Retry</Button>}
        {...rest}
      >
        {message}
      </Centered>
    </div>
  );
}

interface ResourceStateProps<T> {
  state: LoadState<T>;
  onRetry?: () => void;
  /** Rendered when data is ready. */
  children: (data: T) => ReactNode;
  /** Optional: decide that ready data is "empty" and render `empty` instead. */
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  loading?: ReactNode;
  compact?: boolean;
}

/** Renders loading / error / empty / ready for a `useResource` state. */
export function ResourceState<T>({ state, onRetry, children, isEmpty, empty, loading, compact }: ResourceStateProps<T>) {
  if (state.kind === "loading") return <>{loading ?? <LoadingState compact={compact} />}</>;
  if (state.kind === "error") return <ErrorState message={state.message} onRetry={onRetry} inline={compact} />;
  if (isEmpty?.(state.data)) return <>{empty ?? <EmptyState compact={compact}>Nothing to show.</EmptyState>}</>;
  return <>{children(state.data)}</>;
}
