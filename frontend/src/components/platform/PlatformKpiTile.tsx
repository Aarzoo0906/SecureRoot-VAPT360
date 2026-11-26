/**
 * KPI tile for the Super Admin dashboard: a server figure with a tone accent
 * (the label and hint carry the meaning; colour only supports it). A null
 * value is shown as "—", never as 0.
 */
import type { Kpi, KpiTone } from "../../utils/platformOverview";
import { Card } from "../ui/Card";

const accent: Record<KpiTone, string> = {
  default: "bg-border-strong",
  success: "bg-success",
  warning: "bg-warning",
  danger: "bg-critical",
};

export function PlatformKpiTile({ kpi }: { kpi: Kpi }) {
  return (
    <Card className="relative overflow-hidden p-4">
      <span aria-hidden="true" className={`absolute inset-y-0 left-0 w-1 ${accent[kpi.tone]}`} />
      <p className="text-[11px] font-medium uppercase tracking-wide text-text-dim">{kpi.label}</p>
      <p className="mt-1 truncate text-2xl font-semibold tabular-nums text-text-main">{kpi.value ?? "—"}</p>
      {kpi.hint && <p className="mt-1 text-[11px] text-text-muted">{kpi.hint}</p>}
    </Card>
  );
}
