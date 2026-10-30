import { ArrowDownRight, ArrowUpRight, Minus, type LucideIcon } from "lucide-react";
import type { OverviewStat } from "../../types";
import { Card } from "../ui/Card";

interface StatCardProps {
  stat: OverviewStat;
  icon: LucideIcon;
  accent?: "primary" | "secondary" | "warning" | "critical";
}

const accentClasses = {
  primary: "bg-primary/15 text-primary ring-primary/30",
  secondary: "bg-secondary/15 text-secondary ring-secondary/30",
  warning: "bg-warning/15 text-warning ring-warning/30",
  critical: "bg-critical/15 text-critical ring-critical/30",
};

const trendClasses = {
  up: { icon: ArrowUpRight, color: "text-emerald-300" },
  down: { icon: ArrowDownRight, color: "text-emerald-300" },
  flat: { icon: Minus, color: "text-text-dim" },
};

export function StatCard({ stat, icon: Icon, accent = "primary" }: StatCardProps) {
  const trend = stat.trend ? trendClasses[stat.trend.direction] : null;
  const TrendIcon = trend?.icon;

  return (
    <Card className="p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wide text-text-muted">
            {stat.label}
          </p>
          <p className="mt-2 text-3xl font-semibold tabular-nums text-text-main">
            {stat.value.toLocaleString()}
          </p>
        </div>
        <div
          className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ring-1 ring-inset ${accentClasses[accent]}`}
        >
          <Icon className="h-5 w-5" aria-hidden="true" />
        </div>
      </div>
      <div className="mt-3 flex items-center justify-between gap-2 text-xs">
        <span className="truncate text-text-muted">{stat.description}</span>
        {stat.trend && TrendIcon && trend && (
          <span className={`flex shrink-0 items-center gap-0.5 ${trend.color}`}>
            <TrendIcon className="h-3.5 w-3.5" aria-hidden="true" />
            {stat.trend.value}
          </span>
        )}
      </div>
    </Card>
  );
}
