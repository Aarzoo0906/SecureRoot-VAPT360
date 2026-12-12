/**
 * Vulnerability intelligence sources (2026-12-10): OSV / NVD / CISA KEV / FIRST EPSS counts, the source's own dates,
 * the last successful import and a failed or running latest import. Read-only for every tenant member: imports are
 * an operator task on the AutoInspect command line, so this panel offers no import action.
 */
import { Database } from "lucide-react";
import { Card } from "../ui/Card";
import { ResourceState } from "../ui/States";
import { useResource } from "../../hooks/useResource";
import { getIntelligenceStatus } from "../../services/sbomVulnerabilities";
import { formatDateTime } from "../../utils/findings";
import { intelligenceEmpty, intelligenceRows } from "../../utils/intelligenceStatus";

export function IntelligenceSourcesPanel() {
  const status = useResource("sbom-intelligence-status", (signal) => getIntelligenceStatus(signal), { keepPreviousOnReload: true });
  return (
    <Card className="overflow-hidden">
      <details>
        <summary className="flex cursor-pointer items-center gap-2 px-5 py-3 text-sm font-medium text-text-main">
          <Database className="h-4 w-4 text-text-muted" aria-hidden="true" />
          Vulnerability intelligence sources
          {status.state.kind === "ready" && (
            <span className="text-xs font-normal text-text-muted">
              {intelligenceEmpty(status.state.data) ? "· nothing imported yet"
                : `· ${status.state.data.total_active.toLocaleString()} advisories available for matching`}
            </span>
          )}
        </summary>
        <div className="border-t border-border px-5 py-3">
          <ResourceState state={status.state} onRetry={status.reload} compact>
            {(data) => (
              <div className="space-y-2">
                {intelligenceEmpty(data) && (
                  <p role="status" className="text-xs text-text-muted">
                    No vulnerability intelligence has been imported yet. A platform operator imports official OSV, NVD,
                    CISA KEV and FIRST EPSS files with the AutoInspect command line; there is no import from this page.
                  </p>
                )}
                <table className="w-full text-left text-xs">
                  <caption className="sr-only">Vulnerability intelligence sources</caption>
                  <thead className="text-text-muted">
                    <tr>
                      <th scope="col" className="py-1 pr-3 font-medium">Source</th>
                      <th scope="col" className="py-1 pr-3 font-medium">Records</th>
                      <th scope="col" className="py-1 pr-3 font-medium">Source date</th>
                      <th scope="col" className="py-1 pr-3 font-medium">Last successful import</th>
                      <th scope="col" className="py-1 font-medium">Latest import</th>
                    </tr>
                  </thead>
                  <tbody>
                    {intelligenceRows(data).map((r) => (
                      <tr key={r.key} className="border-t border-border/60 align-top">
                        <th scope="row" className="py-1.5 pr-3 font-medium text-text-main">{r.label}</th>
                        <td className="py-1.5 pr-3 tabular-nums">
                          {r.unavailable ? <span className="text-text-muted">Not reported by this server</span>
                            : <>{(r.count ?? 0).toLocaleString()} <span className="text-text-muted">{r.countLabel}</span></>}
                        </td>
                        <td className="py-1.5 pr-3">{r.sourceDate ?? "—"}</td>
                        <td className="py-1.5 pr-3">{r.lastImportAt ? formatDateTime(r.lastImportAt) : "Never"}</td>
                        <td className="py-1.5">
                          {r.latestRun === null ? "—"
                            : r.latestRunProblem === "failed"
                              ? <span className="text-critical-fg">Failed {formatDateTime(r.latestRun.started_at)} ({r.latestRun.rejected} rejected)</span>
                              : r.latestRunProblem === "running"
                                ? <span className="text-warning-fg">Running since {formatDateTime(r.latestRun.started_at)}</span>
                                : <span>Completed: {r.latestRun.inserted} new, {r.latestRun.updated} updated, {r.latestRun.unchanged} unchanged{r.latestRun.rejected ? `, ${r.latestRun.rejected} rejected` : ""}</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <p className="text-xs text-text-muted">
                  Imported files only; there is no live synchronisation. KEV and EPSS add exploitation evidence to matches;
                  they do not create matches.
                </p>
              </div>
            )}
          </ResourceState>
        </div>
      </details>
    </Card>
  );
}
