/**
 * Lazy entry points for the Recharts widgets: `import()` keeps Recharts in
 * a separate chunk that is fetched only when the dashboard renders a chart.
 * Both charts share that one chunk.
 */
import { Component, lazy, Suspense, type ReactNode } from "react";
import type { ScanPoint, TrendPoint } from "../../utils/dashboardData";
import { SkeletonChart } from "../ui/Skeleton";
import { ErrorState } from "../ui/States";

const loadCharts = () => import("./charts/DashboardCharts");
const TrendChartImpl = lazy(() => loadCharts().then((m) => ({ default: m.TrendChart })));
const ScanChartImpl = lazy(() => loadCharts().then((m) => ({ default: m.ScanActivityChart })));

/** A failed chunk download (offline, new deploy) shows an error, not a blank app. */
class ChartBoundary extends Component<{ children: ReactNode }, { failed: boolean; attempt: number }> {
  state = { failed: false, attempt: 0 };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (this.state.failed) {
      return (
        <ErrorState compact title="Chart could not be loaded" message="The chart component failed to download."
                    onRetry={() => this.setState((s) => ({ failed: false, attempt: s.attempt + 1 }))} />
      );
    }
    return <div key={this.state.attempt} className="h-full">{this.props.children}</div>;
  }
}

export function LazyTrendChart({ data }: { data: TrendPoint[] }) {
  return (
    <ChartBoundary>
      <Suspense fallback={<SkeletonChart label="Loading chart" className="h-full" />}>
        <TrendChartImpl data={data} />
      </Suspense>
    </ChartBoundary>
  );
}

export function LazyScanChart({ data }: { data: ScanPoint[] }) {
  return (
    <ChartBoundary>
      <Suspense fallback={<SkeletonChart label="Loading chart" className="h-full" />}>
        <ScanChartImpl data={data} />
      </Suspense>
    </ChartBoundary>
  );
}
