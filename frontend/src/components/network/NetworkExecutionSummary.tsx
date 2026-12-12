/**
 * Administrator-only execution summary of an Nmap job: the five counters the
 * worker recorded in the `execution.completed` audit event (or the failure /
 * timeout event). Nothing beyond those counters exists server-side, so
 * nothing more is shown; a 403 is reported as a permission answer.
 */
import type { LoadState } from "../../hooks/useResource";
import type { AuditEvent } from "../../services/auditEvents";
import { formatDateTime } from "../../utils/findings";
import type { ExecutionSummary } from "../../utils/network";
import { ErrorState, LoadingState } from "../ui/States";

interface Props { state: LoadState<AuditEvent[]>; summary: ExecutionSummary | null; onRetry: () => void }

const COUNTER_LABELS: Record<keyof NonNullable<ExecutionSummary["counters"]>, string> = {
  hosts_total: "Hosts scanned", hosts_up: "Hosts up", hosts_down: "Hosts down", open_ports: "Open ports", services_identified: "Services identified",
};

export function NetworkExecutionSummary({ state, summary, onRetry }: Props) {
  if (state.kind === "loading") return <LoadingState>Loading execution summary…</LoadingState>;
  if (state.kind === "error") return <ErrorState inline title="Execution summary unavailable" message={/403|permission/i.test(state.message) ? "The audit log is restricted to administrators." : state.message} onRetry={onRetry} />;
  if (!summary) return <p className="text-text-dim">No execution event is recorded for this job (it may have been refused before execution, or cancelled).</p>;
  const tone = summary.outcome === "completed" ? "text-success-fg" : "text-critical-fg";
  return (
    <div className="space-y-2">
      <p className="text-text-muted">
        <span className={`font-medium ${tone}`}>{summary.outcome === "completed" ? "Execution completed" : summary.outcome === "timed_out" ? "Execution timed out" : "Execution failed"}</span>
        {" · "}{formatDateTime(summary.occurredAt)}
        {summary.scannerVersion && <> · nmap {summary.scannerVersion}</>}
        {summary.durationSeconds != null && <> · {Math.round(summary.durationSeconds)}s</>}
      </p>
      {summary.counters ? (
        <dl className="grid grid-cols-2 gap-2 sm:grid-cols-5" aria-label="Execution summary counters">
          {(Object.keys(COUNTER_LABELS) as (keyof typeof COUNTER_LABELS)[]).map((k) => (
            <div key={k} className="rounded-lg border border-border bg-surface-base/40 px-3 py-2">
              <dt className="text-[10px] uppercase tracking-wide text-text-dim">{COUNTER_LABELS[k]}</dt>
              <dd className="text-lg font-semibold text-text-main">{summary.counters![k]}</dd>
            </div>
          ))}
        </dl>
      ) : <p className="text-text-dim">{summary.detail}</p>}
      {summary.findingCount != null && <p className="text-text-dim">{summary.findingCount} finding(s) reported by the adapter in this run (rule-derived only).</p>}
      <p className="text-text-dim">Source: audit event metadata written by the worker. Per-host and per-port detail was not retained.</p>
    </div>
  );
}
