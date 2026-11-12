import type { SeverityCount } from "../../types";
import { Card, CardHeader } from "../ui/Card";
import { severityStyles } from "../../utils/severity";

interface SeverityOverviewProps {
  distribution: SeverityCount[];
  /** Shown under the title; the caller states what the counts are. */
  caption?: string;
  state?: "loading" | "ready" | "error";
}

/**
 * Pure CSS severity distribution. A chart library is not needed for a
 * five-bucket bar; if richer charts are required later, Recharts is the
 * lightweight recommendation.
 */
export function SeverityOverview({ distribution, caption, state = "ready" }: SeverityOverviewProps) {
  const total = distribution.reduce((sum, item) => sum + item.count, 0);
  const max = Math.max(...distribution.map((item) => item.count), 1);

  return (
    <Card className="flex h-full flex-col">
      <CardHeader
        title="Vulnerability Severity Overview"
        description={state === "loading" ? "Loading…" : state === "error" ? "Could not load counts" : caption ?? `${total} active findings by severity`}
      />
      <div className="flex-1 px-5 py-4">
        {/* Stacked distribution strip */}
        <div
          className="flex h-2.5 w-full overflow-hidden rounded-full bg-surface-raised"
          role="img"
          aria-label={distribution.map((d) => `${d.severity} ${d.count}`).join(", ")}
        >
          {distribution.map((item) => (
            <div
              key={item.severity}
              className={severityStyles[item.severity].bar}
              style={{ width: `${total ? (item.count / total) * 100 : 0}%` }}
            />
          ))}
        </div>

        <ul className="mt-5 space-y-3">
          {distribution.map((item) => {
            const percent = total ? Math.round((item.count / total) * 100) : 0;
            return (
              <li key={item.severity} className="text-xs">
                <div className="mb-1 flex items-center justify-between">
                  <span className="flex items-center gap-2 text-text-main">
                    <span
                      className={`h-2 w-2 rounded-sm ${severityStyles[item.severity].bar}`}
                      aria-hidden="true"
                    />
                    {item.severity}
                  </span>
                  <span className="tabular-nums text-text-muted">
                    {item.count} <span className="text-text-dim">({percent}%)</span>
                  </span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-surface-raised">
                  <div
                    className={`h-1.5 rounded-full ${severityStyles[item.severity].bar}`}
                    style={{ width: `${(item.count / max) * 100}%` }}
                  />
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </Card>
  );
}
