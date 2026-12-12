/**
 * Lazy entry points for the Recharts widgets: `import()` keeps Recharts in
 * a separate chunk that is fetched only when the dashboard renders a chart.
 * Both charts share that one chunk.
 *
 * Retry (2026-11-26): the previous module-level React.lazy() cached a rejected
 * import for good, so after one failed download (the dev server answering
 * `504 Outdated Optimize Dep`) every chart stayed on "Chart could not be
 * loaded" and Retry could never recover. The chunk is now loaded by a hook,
 * once per attempt, so Retry really downloads again; a failed chunk download
 * also offers a page reload, which fetches the current build.
 */
import { Component, useEffect, useState, type ReactNode } from "react";
import type { ClosurePoint, ScanPoint, TrendPoint } from "../../utils/dashboardData";
import { isChunkLoadError } from "../../utils/chunkErrors";
import { Button } from "../ui/Button";
import { SkeletonChart } from "../ui/Skeleton";
import { ErrorState } from "../ui/States";

type ChartsModule = typeof import("./charts/DashboardCharts");
const loadCharts = (): Promise<ChartsModule> => import("./charts/DashboardCharts");

type ModuleState = { kind: "loading" } | { kind: "ready"; module: ChartsModule } | { kind: "error"; error: unknown };

/** Download the chart chunk; `retry()` starts a fresh download. */
function useChartsModule(): { state: ModuleState; retry: () => void } {
  const [attempt, setAttempt] = useState(0);
  const [state, setState] = useState<ModuleState>({ kind: "loading" });
  useEffect(() => {
    let alive = true;
    loadCharts().then(
      (module) => { if (alive) setState({ kind: "ready", module }); },
      (error: unknown) => { if (alive) setState({ kind: "error", error }); },
    );
    return () => { alive = false; };
  }, [attempt]);
  return { state, retry: () => { setState({ kind: "loading" }); setAttempt((a) => a + 1); } };
}

function ChartFailed({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  const chunk = isChunkLoadError(error);
  return (
    <div className="flex h-full flex-col items-center justify-center gap-2">
      <ErrorState compact title="Chart could not be loaded"
                  message={chunk ? "The chart code could not be downloaded. Retry, or reload the page to fetch the current version."
                                 : "The chart could not be drawn from this data."}
                  onRetry={onRetry} />
      {chunk && <Button size="sm" variant="ghost" onClick={() => window.location.reload()}>Reload page</Button>}
    </div>
  );
}

/** An error while drawing a chart shows an error state, not a blank dashboard. */
class ChartBoundary extends Component<{ children: ReactNode; onRetry: () => void }, { error: unknown }> {
  state: { error: unknown } = { error: null };
  static getDerivedStateFromError(error: unknown) {
    return { error };
  }
  render() {
    if (this.state.error) return <ChartFailed error={this.state.error} onRetry={() => { this.setState({ error: null }); this.props.onRetry(); }} />;
    return this.props.children;
  }
}

function ChartFrame({ render }: { render: (module: ChartsModule) => ReactNode }) {
  const { state, retry } = useChartsModule();
  if (state.kind === "loading") return <SkeletonChart label="Loading chart" className="h-full" />;
  if (state.kind === "error") return <ChartFailed error={state.error} onRetry={retry} />;
  return <ChartBoundary onRetry={retry}><div className="h-full">{render(state.module)}</div></ChartBoundary>;
}

export function LazyTrendChart({ data }: { data: TrendPoint[] }) {
  return <ChartFrame render={(m) => <m.TrendChart data={data} />} />;
}

export function LazyScanChart({ data }: { data: ScanPoint[] }) {
  return <ChartFrame render={(m) => <m.ScanActivityChart data={data} />} />;
}

export function LazyOpenTrendChart({ data }: { data: TrendPoint[] }) {
  return <ChartFrame render={(m) => <m.OpenTrendChart data={data} />} />;
}

export function LazyClosureChart({ data }: { data: ClosurePoint[] }) {
  return <ChartFrame render={(m) => <m.ClosureChart data={data} />} />;
}
