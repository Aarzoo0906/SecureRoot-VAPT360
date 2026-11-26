/**
 * Lazy entry points for the Super Admin dashboard charts (2026-11-26).
 *
 * React.lazy caches a rejected import for the lifetime of the lazy
 * component, so a module-level `lazy()` can never recover from one failed
 * chunk download. The chart chunk is therefore loaded by a hook, once per
 * attempt: "Retry" bumps the counter and really runs a new import(). No
 * component is created during render (same pattern as dashboard/LazyCharts).
 * When the browser reports that the chunk itself could not be fetched
 * (typically after a new deploy), "Reload page" is offered as well.
 */
import { AlertTriangle, BarChart3 } from "lucide-react";
import { Component, useEffect, useState, type ReactNode } from "react";
import { hasActivity, hasUsers, isChunkLoadError, type ActivityPoint, type UsersPoint } from "../../utils/platformOverview";
import { Button } from "../ui/Button";
import { SkeletonChart } from "../ui/Skeleton";
import { EmptyState } from "../ui/States";

type ChartKind = "activity" | "users";

type ChartsModule = typeof import("./PlatformCharts");
type LoadState = { kind: "loading" } | { kind: "ready"; module: ChartsModule } | { kind: "error"; error: unknown };

/** Download the chart chunk; a new attempt runs a new import(). */
function useChartsModule(attempt: number): LoadState {
  const [state, setState] = useState<{ attempt: number; value: LoadState }>({ attempt, value: { kind: "loading" } });
  useEffect(() => {
    let alive = true;
    import("./PlatformCharts").then(
      (module) => { if (alive) setState({ attempt, value: { kind: "ready", module } }); },
      (error: unknown) => { if (alive) setState({ attempt, value: { kind: "error", error } }); },
    );
    return () => { alive = false; };
  }, [attempt]);
  return state.attempt === attempt ? state.value : { kind: "loading" };
}

interface BoundaryProps {
  children: ReactNode;
  onRetry: () => void;
}

class ChartErrorBoundary extends Component<BoundaryProps, { error: unknown }> {
  state: { error: unknown } = { error: null };

  static getDerivedStateFromError(error: unknown) {
    return { error };
  }

  private retry = () => {
    this.setState({ error: null });
    this.props.onRetry();
  };

  render() {
    const { error } = this.state;
    if (error === null) return this.props.children;
    return <ChartFailure error={error} onRetry={this.retry} />;
  }
}

function ChartFailure({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  const chunk = isChunkLoadError(error);
  return (
    <div role="alert" className="flex h-full flex-col items-center justify-center gap-2 px-4 py-6 text-center">
      <AlertTriangle className="h-5 w-5 text-critical" aria-hidden="true" />
      <p className="text-sm font-medium text-text-main">Chart could not be loaded</p>
      <p className="max-w-sm text-xs text-text-muted">
        {chunk
          ? "The chart code could not be downloaded. This usually happens after the application was updated; reloading the page fetches the current version."
          : "The chart failed to render. The figures above are unaffected."}
      </p>
      <div className="mt-1 flex flex-wrap justify-center gap-2">
        <Button size="sm" onClick={onRetry}>Retry</Button>
        {chunk && <Button size="sm" variant="secondary" onClick={() => window.location.reload()}>Reload page</Button>}
      </div>
    </div>
  );
}

function LazyChart({ kind, data, label }: { kind: ChartKind; data: ActivityPoint[] | UsersPoint[]; label: string }) {
  const [attempt, setAttempt] = useState(0);
  const retry = () => setAttempt((a) => a + 1);
  const state = useChartsModule(attempt);
  if (state.kind === "loading") return <SkeletonChart label={`Loading ${label}`} className="h-full" />;
  if (state.kind === "error") return <ChartFailure error={state.error} onRetry={retry} />;
  const m = state.module;
  return (
    <ChartErrorBoundary key={attempt} onRetry={retry}>
      <figure aria-label={label} className="m-0 h-full">
        {kind === "activity"
          ? <m.PlatformActivityChart data={data as ActivityPoint[]} />
          : <m.UsersPerOrganizationChart data={data as UsersPoint[]} />}
      </figure>
    </ChartErrorBoundary>
  );
}

/** Loading skeleton while the overview itself is loading. */
export function PlatformChartSkeleton({ label }: { label: string }) {
  return <SkeletonChart label={`Loading ${label}`} className="h-full" />;
}

export function LazyPlatformActivityChart({ data }: { data: ActivityPoint[] }) {
  if (!hasActivity(data)) {
    return (
      <EmptyState compact className="h-full" icon={<BarChart3 className="h-5 w-5" aria-hidden="true" />}>
        No activity in the last 14 days.
      </EmptyState>
    );
  }
  return <LazyChart kind="activity" data={data} label="Platform activity, last 14 days" />;
}

export function LazyUsersPerOrganizationChart({ data }: { data: UsersPoint[] }) {
  if (!hasUsers(data)) {
    return (
      <EmptyState compact className="h-full" icon={<BarChart3 className="h-5 w-5" aria-hidden="true" />}>
        No organisation has users yet.
      </EmptyState>
    );
  }
  return <LazyChart kind="users" data={data} label="Users per organisation" />;
}
