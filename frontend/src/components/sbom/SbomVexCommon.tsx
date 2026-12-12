/**
 * Shared pieces of the VEX screens (Phase 2B): status, correlation and source
 * badges, the provenance notice, review reasons and the pair explanation.
 * Every value from a VEX document is rendered as plain text, never as HTML.
 */
import { AlertTriangle, ShieldQuestion } from "lucide-react";
import type { VexPair } from "../../services/sbomVex";
import {
  CORRELATION_VIEW, EFFECTIVE_SOURCE_LABELS, isReviewState, isVexStatus, LIFECYCLE_LABELS, PROVENANCE_NOTE, reasonText, REVIEW_STATE_VIEW,
  STATEMENT_REVIEW_LABELS, STATUS_VIEW, type CorrelationStatus, type EffectiveSource, type VexTone,
} from "../../utils/sbomVex";

const BASE = "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset";
const TONES: Record<VexTone, string> = {
  danger: "bg-critical/15 text-critical-fg ring-critical/40",
  success: "bg-success/15 text-success-fg ring-success/40",
  warning: "bg-warning/15 text-warning-fg ring-warning/40",
  neutral: "bg-info/15 text-text-muted ring-info/40",
};

export function VexStatusBadge({ status }: { status: string | null | undefined }) {
  if (!status) return <span className="text-xs text-text-muted">No VEX status</span>;
  if (!isVexStatus(status)) return <span className={`${BASE} ${TONES.neutral}`}>{status}</span>;
  const view = STATUS_VIEW[status];
  return <span className={`${BASE} ${TONES[view.tone]}`} title={view.description}>{view.label}</span>;
}

export function CorrelationBadge({ status }: { status: CorrelationStatus }) {
  const view = CORRELATION_VIEW[status] ?? { label: status, tone: "neutral" as const };
  return <span className={`${BASE} ${TONES[view.tone]}`}>{view.label}</span>;
}

export function SourceBadge({ source }: { source: EffectiveSource }) {
  const tone: VexTone = source === "analyst" ? "success" : "warning";
  return <span className={`${BASE} ${TONES[tone]}`}>{EFFECTIVE_SOURCE_LABELS[source]}</span>;
}

/** Review state of a pair (M1): awaiting review, conflicting, accepted, rejected, decided, stale, reopened. */
export function ReviewStateBadge({ state }: { state: string }) {
  if (!isReviewState(state)) return <span className={`${BASE} ${TONES.neutral}`}>{state}</span>;
  const view = REVIEW_STATE_VIEW[state];
  return <span className={`${BASE} ${TONES[view.tone]}`} title={view.description} data-testid="vex-review-state">{view.label}</span>;
}

/** A statement's own review: imported / unverified until an analyst accepts or rejects it. */
export function StatementReviewBadge({ review }: { review: "unreviewed" | "accepted" | "rejected" }) {
  const tone: VexTone = review === "accepted" ? "success" : review === "rejected" ? "neutral" : "warning";
  return <span className={`${BASE} ${TONES[tone]}`}>{STATEMENT_REVIEW_LABELS[review] ?? review}</span>;
}

export function LifecycleBadge({ lifecycle }: { lifecycle: string }) {
  const tone: VexTone = lifecycle === "active" ? "success" : lifecycle === "withdrawn" ? "danger" : "neutral";
  return <span className={`${BASE} ${TONES[tone]}`}>{LIFECYCLE_LABELS[lifecycle] ?? lifecycle}</span>;
}

export function ProvenanceNote({ compact = false }: { compact?: boolean }) {
  return (
    <p className={`flex items-start gap-1.5 text-text-muted ${compact ? "text-[11px]" : "text-xs"}`} data-testid="vex-provenance">
      <ShieldQuestion className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {PROVENANCE_NOTE}
    </p>
  );
}

export function ReviewReasons({ reasons }: { reasons: readonly string[] }) {
  if (!reasons.length) return null;
  return (
    <ul className="space-y-1" aria-label="Why review is required">
      {reasons.map((r) => (
        <li key={r} className="flex items-start gap-1.5 text-xs text-warning-fg">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />{reasonText(r)}
        </li>
      ))}
    </ul>
  );
}

/** The server's explanation of a pair: fixed sentences assembled from codes, shown as text. */
export function PairExplanation({ pair }: { pair: Pick<VexPair, "explanation"> }) {
  return <p className="whitespace-pre-line text-xs leading-relaxed text-text-muted" data-testid="vex-explanation">{pair.explanation}</p>;
}

export function StaleCorrelationNotice({ stale }: { stale: boolean }) {
  if (!stale) return null;
  return (
    <div role="status" className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-4 py-2 text-xs text-warning-fg">
      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      SBOM documents were imported after some VEX documents were correlated. Open those documents and choose Re-correlate to apply
      their statements to the current inventory.
    </div>
  );
}
