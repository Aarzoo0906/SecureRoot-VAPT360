/** Vulnerability trend: GET /dashboard/finding-trends, trimmed to the selected range. */
import { useResource } from "../../hooks/useResource";
import { getFindingTrends } from "../../services/dashboard";
import { isTrendEmpty, shapeTrend, trendDays, trendTotals } from "../../utils/dashboardData";
import { SkeletonChart } from "../ui/Skeleton";
import { LazyTrendChart } from "./LazyCharts";
import { Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

export function TrendWidget({ query, range, queryKey }: WidgetQueryProps) {
  const days = trendDays(range);
  const trends = useResource(`dash-trends:${queryKey}:${days}`, (signal) => getFindingTrends(query, days, signal));
  const points = trends.data ? shapeTrend(trends.data, range) : [];
  const totals = trendTotals(points);
  return (
    <Widget title="Vulnerability Trend" id="trend-heading"
            description="New, resolved and reopened findings per day (UTC), with the open backlog at day end">
      <WidgetBody state={trends.state} onRetry={trends.reload} skeleton={<SkeletonChart label="Loading trend" className="h-72" />}
                  isEmpty={(rows) => isTrendEmpty(shapeTrend(rows, range))}
                  emptyTitle="No finding activity in this period"
                  emptyText="Nothing was detected, resolved or reopened in the selected range and filters.">
        {() => (
          <div className="px-3 pb-4 pt-3 sm:px-4">
            <dl className="mb-2 flex flex-wrap gap-x-5 gap-y-1 px-2 text-xs">
              <div><dt className="inline text-text-dim">New </dt><dd className="inline font-semibold tabular-nums text-text-main">{totals.new.toLocaleString("en-US")}</dd></div>
              <div><dt className="inline text-text-dim">Resolved </dt><dd className="inline font-semibold tabular-nums text-text-main">{totals.resolved.toLocaleString("en-US")}</dd></div>
              <div><dt className="inline text-text-dim">Reopened </dt><dd className="inline font-semibold tabular-nums text-text-main">{totals.reopened.toLocaleString("en-US")}</dd></div>
              {totals.openEnd !== null && (
                <div><dt className="inline text-text-dim">Open at end </dt><dd className="inline font-semibold tabular-nums text-text-main">{totals.openEnd.toLocaleString("en-US")}</dd></div>
              )}
            </dl>
            <div className="h-64" role="img"
                 aria-label={`Trend chart, ${points.length} days: ${totals.new} new, ${totals.resolved} resolved, ${totals.reopened} reopened${totals.openEnd !== null ? `, ${totals.openEnd} open at the end` : ""}.`}>
              <LazyTrendChart data={points} />
            </div>
          </div>
        )}
      </WidgetBody>
    </Widget>
  );
}
