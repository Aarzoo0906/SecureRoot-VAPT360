/**
 * Contextual risk pieces (Phase 2 completion): the risk badge and the per-component risk card.
 *
 * Everything shown is computed by the backend (risk.py / prioritisation.py): the level, a score ONLY when every
 * input is known, the separate inputs (source vs calculated CVSS, KEV/EPSS, asset criticality and exposure, match
 * confidence, analyst VEX status) and the backend's plain-text explanation. Nothing is calculated here, and an
 * unknown input is always shown as unknown - never as a safe value.
 */
import type { PairRisk, RiskOut } from "../../services/sbomVulnerabilities";
import { MATCH_CLASS_VIEW, RISK_LEVEL_VIEW, riskLabel, severityScoreLabel, unknownsLabel } from "../../utils/sbomVulnerabilities";
import { Card } from "../ui/Card";

const BASE = "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset";
const TONES = {
  danger: "bg-critical/15 text-critical-fg ring-critical/40",
  warning: "bg-warning/15 text-warning-fg ring-warning/40",
  neutral: "bg-info/15 text-text-muted ring-info/40",
  success: "bg-success/15 text-success-fg ring-success/40",
} as const;

export function RiskBadge({ risk, title }: { risk: RiskOut; title?: string }) {
  const view = RISK_LEVEL_VIEW[risk.level];
  return (
    <span className={`${BASE} ${TONES[view?.tone ?? "neutral"]}`} title={title ?? view?.description}
          aria-label={`Contextual risk: ${riskLabel(risk)}`}>
      {riskLabel(risk)}
    </span>
  );
}

const CONTEXT_LABEL: Record<string, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low",
  internet_facing: "Internet-facing", internal: "Internal", isolated: "Isolated",
};

function contextText(value: string | null, knownWorst: string | null): string {
  if (value) return CONTEXT_LABEL[value] ?? value;
  if (knownWorst) return `Unknown for some assets (worst known: ${CONTEXT_LABEL[knownWorst] ?? knownWorst})`;
  return "Unknown";
}

function exploitText(r: PairRisk): string {
  if (r.exploit === "kev") return "Listed in CISA KEV";
  if (r.exploit === "epss_high" || r.exploit === "epss_elevated") return `EPSS ${((r.epss ?? 0) * 100).toFixed(1)}%`;
  if (r.exploit === "none_known") return "No evidence in imported KEV/EPSS data";
  return "No KEV/EPSS data imported (unknown)";
}

/** One row per component of a vulnerability (or per vulnerability of a component), riskiest first (backend order). */
export function PairRiskCard({ risks, title = "Contextual risk by component", showVulnerability = false }: {
  risks: PairRisk[]; title?: string; showVulnerability?: boolean;
}) {
  if (!risks.length) return null;
  return (
    <Card className="overflow-hidden">
      <div className="px-5 pt-4">
        <h3 className="text-sm font-semibold text-text-main">{title}</h3>
        <p className="text-xs text-text-muted">
          Severity, exploitation evidence and the asset context of the SBOM, combined by a documented model. A score is shown
          only when every input is known; unknown inputs never lower the risk. Imported VEX statements do not change it - only an
          analyst decision does.
        </p>
      </div>
      <ul className="divide-y divide-border" aria-label={title}>
        {risks.map((r) => (
          <li key={`${r.canonical_id}:${r.identity_key}`} className="space-y-2 px-5 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <RiskBadge risk={{ level: r.level, score: r.score, provisional: r.provisional }} />
              <span className="text-sm font-medium text-text-main break-all">
                {showVulnerability ? r.canonical_id : (r.package_name ?? "Component")}
              </span>
              {!showVulnerability && r.version && <span className="font-mono text-xs text-text-muted">{r.version}</span>}
              <span className="text-xs text-text-dim">{MATCH_CLASS_VIEW[r.match_class].short} match</span>
            </div>
            <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
              <div><dt className="inline text-text-dim">CVSS: </dt><dd className="inline text-text-main">{severityScoreLabel(r.severity_score, r.severity_origin)}</dd></div>
              <div><dt className="inline text-text-dim">Exploitation: </dt><dd className="inline text-text-main">{exploitText(r)}</dd></div>
              <div><dt className="inline text-text-dim">Analyst VEX: </dt><dd className="inline text-text-main">{r.effective_vex_status?.replace(/_/g, " ") ?? "No decision"}</dd></div>
              <div><dt className="inline text-text-dim">Asset criticality: </dt><dd className="inline text-text-main">{contextText(r.criticality, r.criticality_known_worst)}</dd></div>
              <div><dt className="inline text-text-dim">Asset exposure: </dt><dd className="inline text-text-main">{contextText(r.exposure, r.exposure_known_worst)}</dd></div>
              {r.unknowns.length > 0 && (
                <div><dt className="inline text-text-dim">Unknown: </dt><dd className="inline text-warning-fg">{unknownsLabel(r.unknowns)}</dd></div>
              )}
            </dl>
            <p className="text-xs text-text-muted whitespace-pre-line break-words">{r.explanation}</p>
          </li>
        ))}
      </ul>
    </Card>
  );
}
