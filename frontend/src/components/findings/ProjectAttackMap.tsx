/**
 * Project attack-path map (2026-12-12): the most severe findings of one project on one subway-style map,
 * with an optional AI-written analysis (ai-assistant module). Data: GET /findings (one page, most severe
 * first) and GET /projects/{id}/assets for exposure and criticality.
 */
import { Route } from "lucide-react";
import { useResource } from "../../hooks/useResource";
import { listProjectAssets, type Asset } from "../../services/assets";
import { listFindings, type FindingSummaryItem, type Page } from "../../services/findings";
import { buildAttackGraph, DEFAULT_MAX_FINDINGS } from "../../utils/attackGraph";
import { AiAttackPathAnalysis } from "../ai/AiPanels";
import { Card } from "../ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../ui/States";
import { AttackGraphLegend, AttackGraphSvg } from "./AttackGraph";

const PAGE = 200;

export function ProjectAttackMap({ projectId, projectName }: { projectId: string; projectName: string | null }) {
  const data = useResource<{ findings: Page<FindingSummaryItem>; assets: Asset[] }>(`attack-map:${projectId}`, async (signal) => {
    const [findings, assets] = await Promise.all([
      listFindings({ project_id: projectId, status: ["open", "confirmed", "in_progress", "accepted_risk", "resolved"], sort: "severity", order: "desc", limit: PAGE }, signal),
      listProjectAssets(projectId, { limit: PAGE }, signal),
    ]);
    return { findings, assets };
  });
  const name = projectName ?? "the selected project";
  let body;
  let summary = "";
  if (data.state.kind === "loading") body = <LoadingState compact>Loading findings and assets…</LoadingState>;
  else if (data.state.kind === "error") body = <ErrorState compact message="The attack path map could not be loaded." onRetry={data.reload} />;
  else {
    const { findings, assets } = data.state.data;
    const context = Object.fromEntries(assets.map((a) => [a.id, a]));
    const graph = buildAttackGraph(findings.items, context);
    const notLoaded = Math.max(findings.total - findings.items.length, 0);
    if (graph.drawn === 0) {
      body = <EmptyState compact title="Nothing to draw">No active or resolved findings are recorded for this project. This is not evidence that it is secure.</EmptyState>;
    } else {
      const c = graph.counts;
      summary = `${graph.drawn} finding${graph.drawn === 1 ? "" : "s"} drawn: ${c.confirmed} confirmed, ${c.detected} detected, ${c.theoretical} with no recorded attack vector, ${c.blocked} resolved.`;
      body = (
        <>
          <AttackGraphSvg graph={graph} label={`Attack path map for ${name}. ${summary}`} />
          <AttackGraphLegend />
          <p className="text-[11px] text-text-dim">
            {summary}{" "}
            {graph.omitted + notLoaded > 0 && `The ${DEFAULT_MAX_FINDINGS} most severe are drawn; ${graph.omitted + notLoaded} more are not shown. `}
            Each line is derived from one finding's status, CVSS vector and its asset's recorded exposure. The platform does not record
            exploit chains between findings, so none are drawn; this is not an observed attack.
          </p>
        </>
      );
    }
  }
  return (
    <Card>
      <header className="border-b border-border px-5 py-3">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold text-text-main">
          <Route className="h-4 w-4 text-primary" aria-hidden="true" />Attack path map
        </h3>
        <p className="mt-0.5 text-xs text-text-muted">How the recorded weaknesses of {name} can be reached, and what they put at risk</p>
      </header>
      <div className="space-y-3 px-5 py-3">
        {body}
        <AiAttackPathAnalysis key={projectId} projectId={projectId} projectName={projectName} mapSummary={summary} />
      </div>
    </Card>
  );
}
