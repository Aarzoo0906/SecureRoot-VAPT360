/**
 * "Network assessment results" for one job — honest by construction:
 *   * the retention limitation, always;
 *   * Nmap-derived findings for the job's asset (`GET /findings?project_id&asset_id&scanner=nmap-discovery`)
 *     — the backend has no scan_job_id filter and the list item carries no
 *     job reference, so these are the asset's nmap findings across all runs;
 *   * for administrators only, the execution summary counters from the
 *     `execution.completed` audit event (`GET /audit-events` is admin-only;
 *     other roles are not even asked, and a 403 is shown as such).
 */
import { ExternalLink, Info } from "lucide-react";
import { useAuth } from "../../hooks/useAuth";
import { useResource } from "../../hooks/useResource";
import { listAuditEvents } from "../../services/auditEvents";
import { listFindings } from "../../services/findings";
import type { ScanJob } from "../../services/scanJobs";
import { formatDateTime, severityLabel, shortId, statusLabel } from "../../utils/findings";
import { INVENTORY_LIMITATION, NMAP_SCANNER, executionSummary } from "../../utils/network";
import { isTerminal } from "../../utils/scans";
import { Button } from "../ui/Button";
import { SeverityBadge } from "../ui/SeverityBadge";
import { ResourceState } from "../ui/States";
import { NetworkExecutionSummary } from "./NetworkExecutionSummary";

interface Props { job: ScanJob; onOpenFinding: (id: string) => void; onOpenFindings: () => void }

export function NetworkResultsNotice({ job, onOpenFinding, onOpenFindings }: Props) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const terminal = isTerminal(job.status);
  const findings = useResource(
    `nmap-findings:${job.asset_id}:${job.status}:${job.updated_at}`,
    (signal) => listFindings({ project_id: job.project_id, asset_id: job.asset_id, scanner: NMAP_SCANNER, limit: 20, sort: "severity", order: "desc" }, signal),
  );
  const audit = useResource(
    `nmap-audit:${job.id}:${job.status}`,
    (signal) => listAuditEvents({ scan_job_id: job.id, limit: 100 }, signal),
    { enabled: isAdmin && terminal },
  );

  return (
    <section aria-labelledby="net-results-title" className="space-y-3 rounded-lg border border-border p-3 text-xs">
      <h4 id="net-results-title" className="text-xs font-semibold text-text-main">Network assessment results</h4>
      <p className="flex items-start gap-2 rounded-lg border border-info/40 bg-info/10 px-3 py-2 text-text-muted">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />{INVENTORY_LIMITATION}
      </p>

      {isAdmin ? (
        terminal ? <NetworkExecutionSummary state={audit.state} summary={audit.data ? executionSummary(audit.data) : null} onRetry={audit.reload} />
                 : <p className="text-text-dim">Execution summary appears once the job reaches a terminal state.</p>
      ) : (
        <p className="text-text-dim">Execution summary counters are recorded in the audit log, which is visible to administrators only.</p>
      )}

      <div>
        <div className="flex items-center justify-between gap-2">
          <h5 className="font-medium text-text-main">Nmap-derived findings for this asset</h5>
          <Button size="sm" variant="ghost" onClick={onOpenFindings} icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>Findings page</Button>
        </div>
        <p className="mt-1 text-text-dim">Only selected risky services (e.g. Telnet, FTP, r-services) become findings; a clean host produces none. The platform links findings to assets and scanners, not to one job, so this list covers every Nmap run of the asset, not only this job. Open a finding to see its occurrences per scan job.</p>
        <ResourceState state={findings.state} onRetry={findings.reload} compact isEmpty={(p) => p.items.length === 0}
                       empty={<p className="mt-2 text-text-dim">No Nmap-derived findings are recorded for this asset{terminal ? "" : " yet"}.</p>}>
          {(page) => (
            <ul className="mt-2 divide-y divide-border rounded-lg border border-border">
              {page.items.map((f) => (
                <li key={f.id}>
                  <button type="button" onClick={() => onOpenFinding(f.id)} className="flex w-full flex-wrap items-center gap-2 px-3 py-2 text-left hover:bg-surface-base/60">
                    <SeverityBadge severity={severityLabel[f.severity]} />
                    <span className="min-w-0 flex-1 truncate text-text-main">{f.title}</span>
                    <span className="text-text-dim">{statusLabel[f.status]}</span>
                    <span className="font-mono text-[10px] text-text-dim">{shortId(f.id)} · {formatDateTime(f.last_seen_at)}</span>
                  </button>
                </li>
              ))}
              {page.total > page.items.length && <li className="px-3 py-2 text-text-dim">{page.total - page.items.length} more on the Findings page.</li>}
            </ul>
          )}
        </ResourceState>
      </div>
    </section>
  );
}
