/**
 * Evidence review (Day 24). Shows only what ingestion stored: per occurrence,
 * a redacted excerpt (<= 2,000 chars), its SHA-256, the job and time, the
 * scanner version and secret-filtered metadata. Nothing here downloads a raw
 * artefact, follows a path or fetches scanner output; there is no such API.
 */
import { useState } from "react";
import { errorMessage } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { listOccurrences, type FindingDetail, type FindingOccurrence, type Page } from "../../services/findings";
import { formatDateTime, severityLabel, shortId } from "../../utils/findings";
import { metadataRows, NOT_PROVIDED } from "../../utils/findingReview";
import { Button } from "../ui/Button";
import { SeverityBadge } from "../ui/SeverityBadge";

const PAGE = 20;

function Excerpt({ text }: { text: string | null }) {
  if (!text) return <p className="text-[11px] text-text-dim">No excerpt was stored for this detection.</p>;
  return (
    <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-surface-base p-3 font-mono text-[11px] text-text-muted">{text}</pre>
  );
}

function Hash({ sha }: { sha: string | null }) {
  return sha
    ? <p className="mt-1 break-all font-mono text-[10px] text-text-dim">sha256 {sha}</p>
    : <p className="mt-1 text-[10px] text-text-dim">sha256: {NOT_PROVIDED.toLowerCase()}</p>;
}

interface Props {
  finding: FindingDetail;
  occurrences: Page<FindingOccurrence>;
}

export function EvidencePanel({ finding: f, occurrences: initial }: Props) {
  const toast = useToast();
  const [page, setPage] = useState(initial);
  const [open, setOpen] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const loadMore = async () => {
    setLoading(true);
    try {
      const next = await listOccurrences(f.id, PAGE, page.items.length);
      setPage((current) => ({ ...next, items: [...current.items, ...next.items] }));
    } catch (err) {
      toast.error("Could not load more detections", errorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="space-y-3">
      <div>
        <h4 className="mb-1 text-xs font-semibold text-text-main">Evidence (latest detection, redacted)</h4>
        {f.evidence_seen_at && (
          <p className="mb-1 text-[11px] text-text-dim">
            Recorded {formatDateTime(f.evidence_seen_at)}
            {f.evidence_scan_job_id ? ` · scan job ${shortId(f.evidence_scan_job_id)}` : ""}
          </p>
        )}
        <Excerpt text={f.evidence_excerpt} />
        {f.evidence_excerpt !== null && <Hash sha={f.evidence_sha256} />}
        <p className="mt-1 text-[10px] text-text-dim">
          Excerpts are redacted and limited to 2,000 characters when stored. Raw requests, responses and scanner files are never kept.
        </p>
      </div>

      <div>
        <h4 className="mb-1 text-xs font-semibold text-text-main">Detections ({page.total})</h4>
        {page.items.length === 0 ? (
          <p className="text-[11px] text-text-dim">No detections recorded.</p>
        ) : (
          <ol className="space-y-1.5 text-xs">
            {page.items.map((o) => {
              const expanded = open === o.id;
              const meta = metadataRows(o.metadata);
              return (
                <li key={o.id} className="rounded-lg border border-border px-3 py-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-text-main">
                      <time dateTime={o.seen_at}>{formatDateTime(o.seen_at)}</time> · <SeverityBadge severity={severityLabel[o.severity]} />
                    </p>
                    <Button size="sm" variant="ghost" aria-expanded={expanded} aria-controls={`occ-${o.id}`}
                            onClick={() => setOpen(expanded ? null : o.id)}>
                      {expanded ? "Hide evidence" : "View evidence"}
                    </Button>
                  </div>
                  <p className="font-mono text-[11px] text-text-dim">
                    job {shortId(o.scan_job_id)} · scanner {o.scanner_version ? `v${o.scanner_version}` : "version not reported"}
                    {o.raw_reference ? ` · ref ${o.raw_reference}` : ""}
                  </p>
                  {expanded && (
                    <div id={`occ-${o.id}`} className="mt-2 space-y-2">
                      <Excerpt text={o.evidence_excerpt} />
                      {o.evidence_excerpt !== null && <Hash sha={o.evidence_sha256} />}
                      {meta.length > 0 ? (
                        <dl className="grid grid-cols-1 gap-x-3 gap-y-0.5 text-[11px] sm:grid-cols-[9rem_1fr]">
                          {meta.map(([k, v]) => (
                            <div key={k} className="contents">
                              <dt className="font-mono text-text-dim">{k}</dt>
                              <dd className="break-all text-text-muted">{v}</dd>
                            </div>
                          ))}
                        </dl>
                      ) : <p className="text-[11px] text-text-dim">No detection metadata recorded.</p>}
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
        )}
        {page.items.length < page.total && (
          <Button size="sm" variant="ghost" className="mt-2" onClick={loadMore} disabled={loading}>
            {loading ? "Loading…" : `Show more (${page.total - page.items.length})`}
          </Button>
        )}
      </div>
    </section>
  );
}
