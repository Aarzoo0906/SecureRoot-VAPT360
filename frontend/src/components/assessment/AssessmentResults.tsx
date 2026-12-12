/**
 * Results section for a web/API job, rendered inside the shared job drawer:
 *   * the scanner's results note (how findings are produced and linked);
 *   * administrators only, once the job is terminal: the run facts the adapter
 *     wrote to the `execution.completed` audit event (`GET /audit-events` is
 *     admin-only; other roles are not asked);
 *   * navigation to the Vulnerabilities page. There is no scan_job_id filter
 *     on the findings API, so no per-job list is pretended here.
 */
import { ExternalLink, Info } from "lucide-react";
import { useAuth } from "../../hooks/useAuth";
import { useResource } from "../../hooks/useResource";
import { listAuditEvents } from "../../services/auditEvents";
import type { ScanJob } from "../../services/scanJobs";
import { NUCLEI_ZERO_WARNING, canViewRunSummary, runSummary, type ScannerDescriptor } from "../../utils/assessment";
import { formatDateTime } from "../../utils/findings";
import { isTerminal } from "../../utils/scans";
import { Button } from "../ui/Button";
import { ErrorState, LoadingState } from "../ui/States";

interface Props { scanner: ScannerDescriptor; job: ScanJob; onOpenFindings: () => void }

export function AssessmentResults({ scanner, job, onOpenFindings }: Props) {
  const { user } = useAuth();
  const admin = canViewRunSummary(user);
  const terminal = isTerminal(job.status);
  const audit = useResource(`run-audit:${job.id}:${job.status}`, (signal) => listAuditEvents({ scan_job_id: job.id, limit: 100 }, signal), { enabled: admin && terminal });
  const summary = audit.data ? runSummary(scanner, audit.data) : null;

  return (
    <section aria-labelledby="assess-results-title" className="space-y-3 rounded-lg border border-border p-3 text-xs">
      <h4 id="assess-results-title" className="font-semibold text-text-main">{scanner.shortName} assessment results</h4>
      <p className="flex items-start gap-2 rounded-lg border border-info/40 bg-info/10 px-3 py-2 text-text-muted"><Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />{scanner.resultsNote}</p>
      {scanner.key === "nuclei" && <p className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">{NUCLEI_ZERO_WARNING}</p>}

      {admin ? (
        !terminal ? <p className="text-text-dim">Execution summary appears once the job reaches a terminal state.</p>
        : audit.state.kind === "loading" ? <LoadingState>Loading execution summary…</LoadingState>
        : audit.state.kind === "error" ? <ErrorState inline title="Execution summary unavailable" message={/403|permission/i.test(audit.state.message) ? "The audit log is restricted to administrators." : audit.state.message} onRetry={audit.reload} />
        : !summary ? <p className="text-text-dim">No execution event is recorded for this job (it may have been refused before execution, or cancelled).</p>
        : (
          <div className="space-y-2">
            <p className="text-text-muted">
              <span className={`font-medium ${summary.outcome === "completed" ? "text-success-fg" : "text-critical-fg"}`}>{summary.outcome === "completed" ? "Execution completed" : summary.outcome === "timed_out" ? "Execution timed out" : "Execution failed"}</span>
              {" · "}{formatDateTime(summary.occurredAt)}
            </p>
            {summary.targetResponseObserved === false && (
              <p role="alert" className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">target_response_observed = false: Nuclei recorded no response from the target through the proxy. Nothing was evaluated; this is not a clean result.</p>
            )}
            {summary.facts.length > 0 ? (
              <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3" aria-label="Run facts">
                {summary.facts.map((f) => <div key={f.label} className="rounded-lg border border-border bg-surface-base/40 px-3 py-2"><dt className="text-[10px] uppercase tracking-wide text-text-dim">{f.label}</dt><dd className="break-all text-sm font-semibold text-text-main">{f.value}</dd></div>)}
              </dl>
            ) : <p className="text-text-dim">{summary.detail}</p>}
            <p className="text-text-dim">Source: audit event metadata written by the worker.</p>
          </div>
        )
      ) : <p className="text-text-dim">Run facts are recorded in the audit log, which is visible to administrators only.</p>}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2">
        <p className="text-text-dim">Findings of this asset reported by {scanner.shortName} are listed on the Vulnerabilities page (filter by scanner). They cannot be narrowed to one job there; each finding's detail lists its occurrences per scan job.</p>
        <Button size="sm" variant="ghost" onClick={onOpenFindings} icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>Open Vulnerabilities</Button>
      </div>
    </section>
  );
}
