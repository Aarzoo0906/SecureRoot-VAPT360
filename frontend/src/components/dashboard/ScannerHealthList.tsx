/**
 * Scanner health (GET /dashboard/scanner-health): whether each registered
 * scanner is implemented here, its last run and last success in scope, the
 * version recorded by the last successful run, and the last error. Honesty
 * labels say how a scanner works ("Import only", "Static specification
 * analysis") so nobody mistakes an import for a live scan.
 */
import { AlertTriangle, CheckCircle2, CircleDashed, CircleSlash, Clock } from "lucide-react";
import { useResource } from "../../hooks/useResource";
import { getScannerHealth } from "../../services/dashboard";
import { scannerHealthTone, scannerModeLabel, timeAgo, type HealthTone } from "../../utils/dashboardData";
import { formatDateTime } from "../../utils/findings";
import { moduleLabel } from "../../utils/scans";
import { Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

const toneMeta: Record<HealthTone, { label: string; className: string; Icon: typeof CheckCircle2 }> = {
  ok: { label: "Last run succeeded", className: "text-success-fg", Icon: CheckCircle2 },
  warn: { label: "Last run incomplete", className: "text-warning-fg", Icon: Clock },
  error: { label: "Last run failed", className: "text-critical-fg", Icon: AlertTriangle },
  idle: { label: "Available, not run in scope", className: "text-text-muted", Icon: CircleDashed },
  off: { label: "Not available on this server", className: "text-text-dim", Icon: CircleSlash },
};

export function ScannerHealthList({ query, queryKey }: WidgetQueryProps) {
  const health = useResource(`dash-health:${queryKey}`, (signal) => getScannerHealth(query, signal));
  const now = new Date();
  return (
    <Widget title="Scanner Health" description="Availability and last execution per scanner, within your projects">
      <WidgetBody state={health.state} onRetry={health.reload} isEmpty={(rows) => rows.length === 0}
                  emptyTitle="No scanners registered" emptyText="The server reports no scanners for the selected category.">
        {(rows) => (
          <ul className="divide-y divide-border">
            {rows.map((h) => {
              const tone = toneMeta[scannerHealthTone(h)];
              const mode = scannerModeLabel(h);
              return (
                <li key={h.scanner} className="px-5 py-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-text-main">
                        {h.display_name}
                        {mode && <span className="rounded-md bg-surface-raised px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-text-muted ring-1 ring-inset ring-border-strong">{mode}</span>}
                      </p>
                      <p className="text-[11px] text-text-dim">
                        {(moduleLabel as Record<string, string>)[h.module] ?? h.module}
                        {h.version ? <> · version <span className="font-mono">{h.version}</span></> : " · version not recorded"}
                      </p>
                    </div>
                    <span className={`flex shrink-0 items-center gap-1 text-xs ${tone.className}`}>
                      <tone.Icon className="h-3.5 w-3.5" aria-hidden="true" />{tone.label}
                    </span>
                  </div>
                  <dl className="mt-1.5 grid grid-cols-2 gap-x-4 text-[11px]">
                    <div className="min-w-0"><dt className="text-text-dim">Last execution</dt>
                      <dd className="truncate text-text-muted" title={formatDateTime(h.last_run_at)}>{h.last_run_at ? timeAgo(h.last_run_at, now) : "Never in scope"}</dd></div>
                    <div className="min-w-0"><dt className="text-text-dim">Last success</dt>
                      <dd className="truncate text-text-muted" title={formatDateTime(h.last_success_at)}>{h.last_success_at ? timeAgo(h.last_success_at, now) : "None in scope"}</dd></div>
                  </dl>
                  {h.last_error && (
                    <p className="mt-1.5 break-words rounded-md bg-critical/10 px-2 py-1 text-[11px] text-critical-fg">{h.last_error}</p>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </WidgetBody>
    </Widget>
  );
}
