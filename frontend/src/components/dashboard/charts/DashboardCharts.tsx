/**
 * Recharts widgets. This module is only reached through React.lazy (see
 * LazyCharts.tsx), so Recharts lands in its own chunk and the main bundle
 * does not grow. Animations are off under prefers-reduced-motion.
 */
import {
  Area, Bar, BarChart, CartesianGrid, ComposedChart, Legend, Line, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { usePrefersReducedMotion } from "../../../hooks/useMotion";
import type { ClosurePoint, ScanPoint, TrendPoint } from "../../../utils/dashboardData";

const AXIS = { stroke: "#5a6480", fontSize: 11, tickLine: false, axisLine: false } as const;
const GRID = "#dfe5f1";
const tooltipStyle = {
  contentStyle: { background: "#ffffff", border: "1px solid #c5cfe3", borderRadius: 6, fontSize: 12, color: "#030a35", boxShadow: "0 2px 6px rgb(11 37 69 / 0.08)" },
  labelStyle: { color: "#030a35", fontWeight: 600 },
  itemStyle: { color: "#465068" },
  cursor: { fill: "rgba(11, 37, 69, 0.05)" },
};
const legendStyle = { fontSize: 11, color: "#465068", paddingTop: 8 };

const TREND_COLORS = { new: "#b3261e", resolved: "#1b7f5a", reopened: "#6b4fa0", open: "#125bfe" } as const;
const SCAN_COLORS = { completed: "#1b7f5a", failed: "#b3261e", other: "#7c8a99" } as const;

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

/** Simplified view: the open backlog as an area, with new findings per day as bars. */
export function OpenTrendChart({ data }: { data: TrendPoint[] }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <ComposedChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="label" {...AXIS} minTickGap={24} />
        <YAxis {...AXIS} allowDecimals={false} />
        <Tooltip {...tooltipStyle} />
        <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
        <Area type="monotone" dataKey="open" name="Open at day end" stroke={TREND_COLORS.open} strokeWidth={2} fill={TREND_COLORS.open} fillOpacity={0.12}
              isAnimationActive={!reduced} />
        <Bar dataKey="new" name="New that day" fill={TREND_COLORS.new} radius={[3, 3, 0, 0]} maxBarSize={12} isAnimationActive={!reduced} />
      </ComposedChart>
    </ResponsiveContainer>
  );
}

/** Simplified view: closed per day as bars against opened (new + reopened) as a line. */
export function ClosureChart({ data }: { data: ClosurePoint[] }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <ComposedChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="label" {...AXIS} minTickGap={24} />
        <YAxis {...AXIS} allowDecimals={false} />
        <Tooltip {...tooltipStyle} />
        <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
        <Bar dataKey="closed" name="Closed" fill={TREND_COLORS.resolved} radius={[3, 3, 0, 0]} maxBarSize={14} isAnimationActive={!reduced} />
        <Line type="monotone" dataKey="opened" name="Opened (new + reopened)" stroke={TREND_COLORS.new} strokeWidth={2} dot={false} isAnimationActive={!reduced} />
      </ComposedChart>
    </ResponsiveContainer>
  );
}
