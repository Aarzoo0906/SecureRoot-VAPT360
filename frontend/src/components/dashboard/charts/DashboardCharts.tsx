/**
 * Recharts widgets. This module is only reached through React.lazy (see
 * LazyCharts.tsx), so Recharts lands in its own chunk and the main bundle
 * does not grow. Animations are off under prefers-reduced-motion.
 */
import {
  Bar, BarChart, CartesianGrid, ComposedChart, Legend, Line, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { usePrefersReducedMotion } from "../../../hooks/useMotion";
import type { ScanPoint, TrendPoint } from "../../../utils/dashboardData";

const AXIS = { stroke: "#8a99b0", fontSize: 11, tickLine: false, axisLine: false } as const;
const GRID = "#1e293b";
const tooltipStyle = {
  contentStyle: { background: "#16233b", border: "1px solid #273449", borderRadius: 8, fontSize: 12, color: "#f8fafc" },
  labelStyle: { color: "#f8fafc", fontWeight: 600 },
  itemStyle: { color: "#cbd5e1" },
  cursor: { fill: "rgba(148, 163, 184, 0.08)" },
};
const legendStyle = { fontSize: 11, color: "#94a3b8", paddingTop: 8 };

const TREND_COLORS = { new: "#f87171", resolved: "#10b981", reopened: "#a78bfa", open: "#60a5fa" } as const;
const SCAN_COLORS = { completed: "#10b981", failed: "#ef4444", other: "#64748b" } as const;

export function TrendChart({ data }: { data: TrendPoint[] }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <ComposedChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="label" {...AXIS} minTickGap={24} />
        <YAxis yAxisId="count" {...AXIS} allowDecimals={false} />
        <YAxis yAxisId="open" orientation="right" {...AXIS} allowDecimals={false} />
        <Tooltip {...tooltipStyle} />
        <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
        <Bar yAxisId="count" dataKey="new" name="New" fill={TREND_COLORS.new} radius={[3, 3, 0, 0]} maxBarSize={14} isAnimationActive={!reduced} />
        <Bar yAxisId="count" dataKey="resolved" name="Resolved" fill={TREND_COLORS.resolved} radius={[3, 3, 0, 0]} maxBarSize={14} isAnimationActive={!reduced} />
        <Bar yAxisId="count" dataKey="reopened" name="Reopened" fill={TREND_COLORS.reopened} radius={[3, 3, 0, 0]} maxBarSize={14} isAnimationActive={!reduced} />
        <Line yAxisId="open" type="monotone" dataKey="open" name="Open backlog" stroke={TREND_COLORS.open} strokeWidth={2} dot={false}
              isAnimationActive={!reduced} />
      </ComposedChart>
    </ResponsiveContainer>
  );
}

export function ScanActivityChart({ data }: { data: ScanPoint[] }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="label" {...AXIS} minTickGap={24} />
        <YAxis {...AXIS} allowDecimals={false} />
        <Tooltip {...tooltipStyle} />
        <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
        <Bar dataKey="completed" name="Completed" stackId="s" fill={SCAN_COLORS.completed} maxBarSize={18} isAnimationActive={!reduced} />
        <Bar dataKey="failed" name="Failed" stackId="s" fill={SCAN_COLORS.failed} maxBarSize={18} isAnimationActive={!reduced} />
        <Bar dataKey="other" name="Queued / running / cancelled" stackId="s" fill={SCAN_COLORS.other} radius={[3, 3, 0, 0]} maxBarSize={18}
             isAnimationActive={!reduced} />
      </BarChart>
    </ResponsiveContainer>
  );
}
