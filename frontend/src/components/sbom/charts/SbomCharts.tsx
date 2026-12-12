/**
 * Recharts widgets for the SBOM overview. Reached only through
 * LazySbomCharts.tsx, so Recharts stays in a separate chunk. Same axis,
 * tooltip and legend styling as the dashboard charts.
 */
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis, Legend } from "recharts";
import { usePrefersReducedMotion } from "../../../hooks/useMotion";

const AXIS = { stroke: "#5a6480", fontSize: 11, tickLine: false, axisLine: false } as const;
const GRID = "#dfe5f1";
const tooltipStyle = {
  contentStyle: { background: "#ffffff", border: "1px solid #c5cfe3", borderRadius: 6, fontSize: 12, color: "#030a35", boxShadow: "0 2px 6px rgb(11 37 69 / 0.08)" },
  labelStyle: { color: "#030a35", fontWeight: 600 },
  itemStyle: { color: "#465068" },
  cursor: { fill: "rgba(11, 37, 69, 0.05)" },
};
const legendStyle = { fontSize: 11, color: "#465068", paddingTop: 8 };

const STATUS_COLORS: Record<string, string> = {
  valid: "#1b7f5a", completed: "#1b7f5a", warnings: "#b9770e", failed: "#b3261e", other: "#7c8a99",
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
        <Bar dataKey="value" name="Documents" fill="#125bfe" radius={[0, 3, 3, 0]} maxBarSize={18} isAnimationActive={!reduced} />
      </BarChart>
    </ResponsiveContainer>
  );
}
