/**
 * SBOM evidence of a finding (Phase 2 completion, workstream C), shown on the Finding detail only while the
 * "sbom-vulnerabilities" module is enabled: GET /api/v1/sbom/findings/{id}/sbom-links.
 *
 * For each link: the vulnerability and component, how the link was made (promoted / linked), the CURRENT match class
 * in the latest analysis, and the effective VEX status - ANALYST decisions only. When an analyst decision suggests a
 * different finding status (not affected -> false positive, fixed -> resolved; a reopened/stale decision -> reopen) the
 * suggestion is SHOWN with a prepared reason; applying it is an explicit click that uses the normal finding status
 * workflow (PATCH /findings/{id}/status with expected_status, audited, reversible). Nothing changes automatically.
 */
import { Boxes } from "lucide-react";
import { useState } from "react";
import { useResource } from "../../hooks/useResource";
import { ApiError } from "../../services/api";
import { updateStatus, type ApiFindingStatus, type FindingDetail } from "../../services/findings";
import { getFindingSbomLinks } from "../../services/sbomVulnerabilities";
import { MATCH_CLASS_VIEW } from "../../utils/sbomVulnerabilities";
import { Button } from "../ui/Button";

const STATUS_TEXT: Record<string, string> = {
  open: "New", confirmed: "Confirmed", in_progress: "In progress", resolved: "Resolved", accepted_risk: "Accepted risk",
  false_positive: "False positive",
};

export function SbomFindingEvidence({ finding, canChange, onUpdated }: {
  finding: FindingDetail; canChange: boolean; onUpdated: (f: FindingDetail) => void;
}) {
  const links = useResource(`finding-sbom-links:${finding.id}:${finding.status}`, (signal) => getFindingSbomLinks(finding.id, signal));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (links.state.kind !== "ready" || links.state.data.items.length === 0) return null;

  const apply = async (to: string, reason: string) => {
    setBusy(true);
    setError(null);
    try {
      onUpdated(await updateStatus(finding.id, { status: to as ApiFindingStatus, reason, expected_status: finding.status }));
    } catch (e) {
      setError(e instanceof ApiError && e.status === 409 ? "The finding changed meanwhile; reload it first."
        : e instanceof ApiError && e.status === 403 ? "Your role cannot change this finding." : "The status could not be changed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <h4 className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-text-main">
        <Boxes className="h-3.5 w-3.5" aria-hidden="true" /> SBOM evidence
      </h4>
      <ul className="space-y-2 text-xs">
        {links.state.data.items.map((item) => (
          <li key={item.link.id} className="rounded-lg border border-border px-3 py-2">
            <p className="text-text-main">
              <span className="font-mono">{item.link.canonical_id}</span> in{" "}
              <span className="font-mono break-all">{item.link.purl ?? item.link.identity_key.slice(0, 12)}</span>
            </p>
            <p className="text-text-dim">
              {item.link.link_kind === "promoted" ? "Promoted from SBOM analysis" : "Linked by an analyst"}
              {item.link.match_class ? ` (${MATCH_CLASS_VIEW[item.link.match_class].short} at the time)` : ""}
              {" · now: "}{item.still_matched && item.current_match_class ? MATCH_CLASS_VIEW[item.current_match_class].short : "no longer matched"}
            </p>
            {item.link.reason && <p className="whitespace-pre-wrap break-words text-text-muted">Reason: {item.link.reason}</p>}
            {item.vex && (
              <p className="text-text-muted">
                VEX: {item.vex.effective_status ? `${item.vex.effective_status.replace(/_/g, " ")} (analyst decision)` : `no effective decision (${item.vex.review_state.replace(/_/g, " ")})`}
              </p>
            )}
            {item.suggestion && (
              <div className="mt-1 rounded border border-warning/40 bg-warning/10 px-2 py-1.5 text-warning-fg">
                <p>Suggested: {STATUS_TEXT[item.suggestion.to_status] ?? item.suggestion.to_status}. {item.suggestion.reason}</p>
                {canChange && (
                  <Button size="sm" variant="secondary" className="mt-1" disabled={busy}
                          onClick={() => apply(item.suggestion!.to_status, item.suggestion!.reason)}>
                    Apply suggested status
                  </Button>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
      {error && <p role="alert" className="mt-1 text-xs text-critical-fg">{error}</p>}
    </div>
  );
}
