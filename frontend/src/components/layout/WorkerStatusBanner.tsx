/**
 * Background worker banner (operational readiness). Prominent when no
 * healthy worker is detected or its heartbeat is stale; a quiet one-line
 * confirmation otherwise. It reports whether a worker is available to run
 * queued jobs, never that any particular job is executing.
 */
import { AlertTriangle, CheckCircle2, RefreshCw, ServerCrash } from "lucide-react";
import { workerBanner, type WorkerStatusView } from "../../utils/workerStatus";

const toneClass = {
  ok: "border-transparent text-text-dim",
  warning: "border-warning/40 bg-warning/10 text-warning-fg",
  danger: "border-critical/40 bg-critical/10 text-critical-fg",
  muted: "border-border text-text-dim",
} as const;

export function WorkerStatusBanner({ view, onRefresh }: { view: WorkerStatusView; onRefresh: () => void }) {
  const banner = workerBanner(view);
  if (!banner) return null;
  const Icon = banner.tone === "ok" ? CheckCircle2 : banner.tone === "danger" ? ServerCrash : AlertTriangle;
  return (
    <div role={banner.prominent ? "alert" : "status"} aria-live="polite"
         className={`mb-4 flex items-center gap-2 rounded-lg border px-3 ${banner.prominent ? "py-2 text-sm" : "py-1 text-[11px]"} ${toneClass[banner.tone]}`}>
      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
      <span className="flex-1">{banner.message}</span>
      {banner.prominent && (
        <button type="button" onClick={onRefresh} aria-label="Re-check background worker status"
                className="rounded p-0.5 opacity-80 hover:opacity-100">
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
