/** Recent activity feed (GET /dashboard/recent-activity): audit events in your projects. */
import { useResource } from "../../hooks/useResource";
import { getRecentActivity } from "../../services/dashboard";
import { activityLabel, activityTone, timeAgo } from "../../utils/dashboardData";
import { formatDateTime } from "../../utils/findings";
import { Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

const dot = { ok: "bg-success", error: "bg-critical", neutral: "bg-secondary" } as const;

export function RecentActivity({ query, queryKey }: WidgetQueryProps) {
  const feed = useResource(`dash-activity:${queryKey}`, (signal) => getRecentActivity(query, 20, signal));
  const now = new Date();
  return (
    <Widget title="Recent Activity" description="Scans, findings, reports and access changes in your projects">
      <WidgetBody state={feed.state} onRetry={feed.reload} isEmpty={(rows) => rows.length === 0}
                  emptyTitle="No recent activity" emptyText="Nothing was recorded for the selected range and filters.">
        {(rows) => (
          <ol className="max-h-[28rem] overflow-y-auto px-5 py-3">
            {rows.map((e, i) => (
              <li key={`${e.occurred_at}:${e.event_type}:${i}`} className="relative flex gap-3 pb-4 last:pb-0">
                {i < rows.length - 1 && <span aria-hidden="true" className="absolute left-[4px] top-3 h-full w-px bg-border" />}
                <span aria-hidden="true" className={`relative mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ring-2 ring-surface-card ${dot[activityTone(e)]}`} />
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-baseline justify-between gap-x-2 text-xs">
                    <span className="font-medium text-text-main">{activityLabel(e)}</span>
                    <time dateTime={e.occurred_at} title={formatDateTime(e.occurred_at)} className="text-[11px] text-text-dim">{timeAgo(e.occurred_at, now)}</time>
                  </p>
                  <p className="break-words text-[11px] text-text-muted">{e.detail}</p>
                  <p className="text-[11px] text-text-dim">
                    {e.actor ?? "System"}{e.project_name ? ` · ${e.project_name}` : ""}{e.outcome && e.outcome !== "success" ? ` · ${e.outcome}` : ""}
                  </p>
                </div>
              </li>
            ))}
          </ol>
        )}
      </WidgetBody>
    </Widget>
  );
}
