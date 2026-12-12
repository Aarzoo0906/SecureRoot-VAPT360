/** Status badges for SBOM documents and dependency resolution (same style as ui/StatusBadge). */
import type { SbomDocumentSummary, SbomResolutionStatus } from "../../services/sbom";
import { importStatusView, isUnresolved, RESOLUTION_LABELS, type ImportTone } from "../../utils/sbom";

const TONES: Record<ImportTone, string> = {
  success: "bg-success/15 text-success-fg ring-success/40",
  warning: "bg-warning/15 text-warning-fg ring-warning/40",
  critical: "bg-critical/15 text-critical-fg ring-critical/40",
  info: "bg-info/15 text-text-muted ring-info/40",
};

const BASE = "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset";

export function ImportStatusBadge({ document }: { document: Pick<SbomDocumentSummary, "import_status" | "validation_status"> }) {
  const view = importStatusView(document);
  return <span className={`${BASE} ${TONES[view.tone]}`}>{view.label}</span>;
}

export function ResolutionBadge({ status }: { status: SbomResolutionStatus }) {
  return (
    <span className={`${BASE} ${isUnresolved(status) ? TONES.warning : TONES.success}`} title={RESOLUTION_LABELS[status]}>
      {RESOLUTION_LABELS[status]}
    </span>
  );
}
