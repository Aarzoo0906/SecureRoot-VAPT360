/**
 * Asset risk heatmap (GET /dashboard/asset-severity): assets × severity, CSS
 * grid, colour intensity by count on a square-root scale. Each cell is a
 * button with a full sentence as its name. The Findings page has no URL
 * filters yet, so a cell opens the asset; the asset row header does too.
 */
import { useResource } from "../../hooks/useResource";
import { getAssetSeverity, type AssetRisk } from "../../services/dashboard";
import { heatCellLabel, heatOpacity, heatmapRows } from "../../utils/dashboardData";
import { SEVERITY_ORDER, severityHex, severityName, severityTone } from "../../utils/severity";
import { SkeletonRows } from "../ui/Skeleton";
import { Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

interface AssetHeatmapProps extends WidgetQueryProps {
  onOpenAsset: (asset: AssetRisk) => void;
}

const GRID = "grid grid-cols-[minmax(9rem,1.6fr)_repeat(5,minmax(2.75rem,1fr))] gap-1.5";

export function AssetHeatmap({ query, queryKey, onOpenAsset }: AssetHeatmapProps) {
  const assets = useResource(`dash-heat:${queryKey}`, (signal) => getAssetSeverity(query, 12, signal));
  return (
    <Widget title="Asset Risk Heatmap" id="heatmap-heading"
            description="Active findings per asset and severity; the 12 highest-weighted assets">
      <WidgetBody state={assets.state} onRetry={assets.reload} skeleton={<SkeletonRows rows={6} label="Loading heatmap" />}
                  isEmpty={(rows) => rows.length === 0}
                  emptyTitle="No assets with active findings"
                  emptyText="Assets appear here once completed scans record open, confirmed or in-progress findings in the selected filters.">
        {(rows) => {
          const { rows: heat, max } = heatmapRows(rows);
          return (
            <div className="overflow-x-auto px-4 py-4">
              <div className="min-w-[30rem]" role="group" aria-labelledby="heatmap-heading">
                <div className={`${GRID} mb-1.5`} aria-hidden="true">
                  <span className="text-[11px] font-medium uppercase tracking-wide text-text-dim">Asset</span>
                  {SEVERITY_ORDER.map((s) => (
                    <span key={s} className={`text-center text-[11px] font-medium uppercase tracking-wide ${severityTone[s].text}`}>
                      {s === "informational" ? "Info" : severityName[s]}
                    </span>
                  ))}
                </div>
                <ul className="space-y-1.5">
                  {heat.map(({ asset, cells }) => (
                    <li key={asset.asset_id} className={GRID}>
                      <button type="button" onClick={() => onOpenAsset(asset)}
                              className="min-w-0 rounded-md px-1.5 py-1 text-left hover:bg-surface-raised/60"
                              aria-label={`${asset.asset_name} (${asset.project_name}). Open asset.`}>
                        <span className="block truncate text-xs font-medium text-text-main">{asset.asset_name}</span>
                        <span className="block truncate font-mono text-[11px] text-text-dim">{asset.asset_target}</span>
                      </button>
                      {cells.map((cell) => (
                        <button key={cell.severity} type="button" onClick={() => onOpenAsset(asset)}
                                aria-label={heatCellLabel(cell.count, cell.severity, asset.asset_name)}
                                className="heat-cell relative flex min-h-9 items-center justify-center overflow-hidden rounded-md border border-border text-xs font-semibold tabular-nums">
                          <span aria-hidden="true" className="absolute inset-0"
                                style={{ backgroundColor: severityHex[cell.severity], opacity: heatOpacity(cell.level) }} />
                          <span aria-hidden="true" className={`relative ${cell.count === 0 ? "text-text-dim" : cell.level >= 3 && (cell.severity === "critical" || cell.severity === "high") ? "text-white" : "text-text-main"}`}>
                            {cell.count === 0 ? "·" : cell.count}
                          </span>
                        </button>
                      ))}
                    </li>
                  ))}
                </ul>
                <div className="mt-3 flex flex-wrap items-center justify-end gap-2 text-[11px] text-text-dim" aria-hidden="true">
                  <span>Fewer</span>
                  {[1, 2, 3, 4].map((l) => (
                    <span key={l} className="h-3 w-5 rounded-sm" style={{ backgroundColor: severityHex.critical, opacity: heatOpacity(l) }} />
                  ))}
                  <span>More (max {max})</span>
                </div>
              </div>
            </div>
          );
        }}
      </WidgetBody>
    </Widget>
  );
}
