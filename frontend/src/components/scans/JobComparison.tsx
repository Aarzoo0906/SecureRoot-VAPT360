/**
 * Assessment comparison (Day 26): this completed job against an earlier
 * completed baseline of the same asset, module and scanner. Everything is
 * computed by the backend from recorded occurrences; viewing a comparison
 * changes nothing. "No longer observed" is a candidate, never "resolved".
 */
import { GitCompare } from "lucide-react";
import { useState } from "react";
import { useResource } from "../../hooks/useResource";
import { compareScanJobs, searchProjectScanJobs, type ComparisonCategory, type ScanJob } from "../../services/scanJobs";
import { formatDateTime, shortId, statusLabel } from "../../utils/findings";
import {
  CATEGORY_META, CATEGORY_TABS, comparisonErrorMessage, comparisonUnavailableReason, compatibleBaselines, severityChangeText,
} from "../../utils/scanHistory";
import { Button } from "../ui/Button";
import { Pagination } from "../ui/Pagination";
import { EmptyState, LoadingState } from "../ui/States";

const PAGE = 50;

export function JobComparison({ job, projectId, onOpenFinding }: { job: ScanJob; projectId: string; onOpenFinding: (findingId: string) => void }) {
  const candidates = useResource(`baselines:${job.id}`, (signal) =>
    searchProjectScanJobs(projectId, { asset_id: job.asset_id, scanner: job.scanner, status: ["completed"], order: "desc", limit: 50 }, signal));
  const baselines = candidates.data ? compatibleBaselines(job, candidates.data.items) : [];
  const [chosen, setChosen] = useState<string>("");
  const baselineId = chosen || baselines[0]?.id || "";
  const [category, setCategory] = useState<ComparisonCategory | null>(null);
  const [offset, setOffset] = useState(0);

  const comparison = useResource(
    `comparison:${job.id}:${baselineId}:${category ?? "all"}:${offset}`,
    (signal) => compareScanJobs(projectId, job.id, baselineId, { category: category ?? undefined, limit: PAGE, offset }, signal),
    { enabled: Boolean(baselineId), keepPreviousOnReload: true },
  );

  const unavailable = candidates.state.kind === "ready" ? comparisonUnavailableReason(job, baselines) : null;

  return (
    <section className="space-y-3 rounded-lg border border-border p-3" aria-labelledby={`cmp-${job.id}`}>
      <h4 id={`cmp-${job.id}`} className="flex items-center gap-1.5 text-xs font-semibold text-text-main">
        <GitCompare className="h-3.5 w-3.5" aria-hidden="true" /> Compare with an earlier scan
      </h4>
      {candidates.state.kind === "loading" && <LoadingState compact>Finding earlier scans…</LoadingState>}
      {candidates.state.kind === "error" && <p role="alert" className="text-xs text-critical-fg">{candidates.state.message}</p>}
      {unavailable && <p className="text-xs text-text-dim">{unavailable}</p>}

      {!unavailable && baselines.length > 0 && (
        <label className="block text-[11px] text-text-dim">
          Baseline scan
          <select value={baselineId} onChange={(e) => { setChosen(e.target.value); setOffset(0); }}
                  className="mt-1 w-full rounded-lg border border-border-strong bg-surface-card px-2 py-1.5 text-xs text-text-main">
            {baselines.map((b) => (
              <option key={b.id} value={b.id}>
                {formatDateTime(b.finished_at)} · job {shortId(b.id)} · {b.finding_count ?? 0} finding(s){b.profile_id !== job.profile_id ? " · different profile" : ""}
              </option>
            ))}
          </select>
        </label>
      )}

      {baselineId && comparison.state.kind === "loading" && <LoadingState compact>Comparing…</LoadingState>}
      {baselineId && comparison.state.kind === "error" && (
        <p role="alert" className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-fg">
          {comparisonErrorMessage(comparison.state.error)}
        </p>
      )}
      {baselineId && comparison.data && (() => {
        const c = comparison.data;
        return (
          <div className="space-y-3">
            <p className="text-[11px] text-text-dim">
              Baseline job {shortId(c.baseline_job.id)} ({formatDateTime(c.baseline_job.finished_at)}, {c.baseline_job.finding_count} finding(s))
              → this job {shortId(c.target_job.id)} ({formatDateTime(c.target_job.finished_at)}, {c.target_job.finding_count} finding(s)).
              Matching uses the platform's finding fingerprints; nothing is changed by viewing this comparison.
            </p>
            {c.warnings.length > 0 && (
              <ul role="note" aria-label="Comparison caveats" className="space-y-1 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-[11px] text-warning-fg">
                {c.warnings.map((w) => <li key={w}>Caveat: {w}</li>)}
              </ul>
            )}
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Comparison categories">
              <Button size="sm" variant={category === null ? "primary" : "ghost"} aria-pressed={category === null}
                      onClick={() => { setCategory(null); setOffset(0); }}>All changes</Button>
              {CATEGORY_TABS.map((k) => (
                <Button key={k} size="sm" variant={category === k ? "primary" : "ghost"} aria-pressed={category === k}
                        title={CATEGORY_META[k].description} onClick={() => { setCategory(k); setOffset(0); }}>
                  <span aria-hidden="true">{CATEGORY_META[k].symbol}</span> {CATEGORY_META[k].label} ({c.counts[k] ?? 0})
                </Button>
              ))}
            </div>
            {category && <p className="text-[11px] text-text-dim">{CATEGORY_META[category].description}</p>}
            {c.items.length === 0 ? (
              <EmptyState compact title="Nothing in this category">
                {category === "no_longer_observed" ? "Every finding of the baseline was reported again." : "No findings match this category."}
              </EmptyState>
            ) : (
              <ul className="space-y-1.5">
                {c.items.map((i) => (
                  <li key={i.finding_id} className="rounded-lg border border-border px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[11px] font-medium text-text-muted">
                          <span aria-hidden="true">{CATEGORY_META[i.category].symbol}</span> {CATEGORY_META[i.category].label}
                        </p>
                        <p className="break-words text-text-main">{i.title ?? "Untitled finding"}</p>
                        {i.location && <p className="break-all font-mono text-[11px] text-text-dim">{i.location}</p>}
                        <p className="text-[11px] text-text-dim">
                          Severity: {severityChangeText(i)} · current status {statusLabel[i.current_status]}
                          {i.previously_seen ? " · seen by scans before the baseline" : ""}
                          {i.category === "no_longer_observed"
                            ? (i.analyst_verdict ? ` · analyst verdict: ${i.analyst_verdict.replace(/_/g, " ")}` : " · not verified as fixed")
                            : ""}
                        </p>
                      </div>
                      <Button size="sm" variant="ghost" onClick={() => onOpenFinding(i.finding_id)}>Open finding</Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
            <Pagination total={c.total} limit={PAGE} offset={offset} onOffsetChange={setOffset} noun="findings" />
          </div>
        );
      })()}
    </section>
  );
}
