/**
 * Recharts widgets for the SBOM overview. Reached only through
 * LazySbomCharts.tsx, so Recharts stays in a separate chunk. Same axis,
 * tooltip and legend styling as the dashboard charts.
 */
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis, Legend } from "recharts";
import { usePrefersReducedMotion } from "../../../hooks/useMotion";

const AXIS = { stroke: "#8a99b0", fontSize: 11, tickLine: false, axisLine: false } as const;
const GRID = "#1e293b";
const tooltipStyle = {
  contentStyle: { background: "#16233b", border: "1px solid #273449", borderRadius: 8, fontSize: 12, color: "#f8fafc" },
  labelStyle: { color: "#f8fafc", fontWeight: 600 },
  itemStyle: { color: "#cbd5e1" },
  cursor: { fill: "rgba(148, 163, 184, 0.08)" },
};
const legendStyle = { fontSize: 11, color: "#94a3b8", paddingTop: 8 };

const STATUS_COLORS: Record<string, string> = {
  valid: "#10b981", completed: "#10b981", warnings: "#f59e0b", failed: "#ef4444", other: "#64748b",
};

export function StatusDonut({ data }: { data: Array<{ key: string; label: string; value: number }> }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="label" innerRadius="55%" outerRadius="80%" paddingAngle={2} stroke="none"
             isAnimationActive={!reduced}>
          {data.map((d) => <Cell key={d.key} fill={STATUS_COLORS[d.key] ?? STATUS_COLORS.other} />)}
        </Pie>
        <Tooltip {...tooltipStyle} />
        <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
      </PieChart>
    </ResponsiveContainer>
  );
}

export function FormatBars({ data }: { data: Array<{ label: string; value: number }> }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} layout="vertical" margin={{ top: 4, right: 12, bottom: 0, left: 8 }}>
        <CartesianGrid stroke={GRID} horizontal={false} />
        <XAxis type="number" {...AXIS} allowDecimals={false} />
        <YAxis type="category" dataKey="label" {...AXIS} width={120} />
        <Tooltip {...tooltipStyle} />
        <Bar dataKey="value" name="Documents" fill="#60a5fa" radius={[0, 3, 3, 0]} maxBarSize={18} isAnimationActive={!reduced} />
      </BarChart>
    </ResponsiveContainer>
  );
}
