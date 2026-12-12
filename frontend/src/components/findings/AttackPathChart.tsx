/**
 * Attack path for one finding, drawn as a subway-style map (utils/attackGraph.ts): attacker position →
 * weakness → asset → objectives. Built from recorded finding and asset fields only; missing data is drawn
 * dashed or faint and says what is missing. The asset's exposure and criticality come
 * from GET /assets/{id}; if that cannot be read the entry step stays unknown.
 */
import { useResource } from "../../hooks/useResource";
import { getAsset } from "../../services/assets";
import type { FindingDetail } from "../../services/findings";
import { buildAttackGraph } from "../../utils/attackGraph";
import { buildAttackPath } from "../../utils/attackPath";
import { AttackGraphLegend, AttackGraphSvg } from "./AttackGraph";

export function AttackPathChart({ finding }: { finding: FindingDetail }) {
  const asset = useResource(`attack-path-asset:${finding.asset_id}`, (signal) => getAsset(finding.asset_id, signal));
  const loading = asset.state.kind === "loading";
  const path = buildAttackPath(finding, asset.state.kind === "ready" ? asset.state.data : null);
  const graph = buildAttackGraph([finding], asset.state.kind === "ready" ? { [finding.asset_id]: asset.state.data } : {});

  return (
    <section aria-labelledby="attack-path-heading">
      <h4 id="attack-path-heading" className="mb-1 text-xs font-semibold text-text-main">Attack path</h4>
      <div aria-busy={loading} className="rounded-lg border border-border bg-surface-card px-2 py-1">
        <AttackGraphSvg graph={graph} label={`Attack path for ${finding.title}: ${graph.nodes.map((n) => n.label).join(", ")}`} />
      </div>
      <div className="mt-2"><AttackGraphLegend /></div>
      {path.preconditions.length > 0 && (
        <p className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-text-muted">
          <span className="font-medium text-text-main">Attacker needs:</span>
          {path.preconditions.map((text) => (
            <span key={text} className="rounded-md bg-surface-raised px-1.5 py-0.5 text-text-main">{text}</span>
          ))}
        </p>
      )}
      <p className="mt-2 text-[11px] text-text-dim">
        Derived from the fields recorded for this finding and its asset. It shows how the weakness could be reached, not an observed exploit chain
        {path.unknownCount > 0 && !loading ? `; ${path.unknownCount} step${path.unknownCount === 1 ? " has" : "s have"} no recorded data` : ""}.
      </p>
    </section>
  );
}
