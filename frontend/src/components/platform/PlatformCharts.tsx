/**
 * Recharts widgets for the Super Admin dashboard (2026-11-26). Reached only
 * through LazyPlatformCharts.tsx (React.lazy), so Recharts stays in its own
 * chunk. Styling mirrors dashboard/charts/DashboardCharts.tsx (axis, grid,
 * tooltip and legend tokens); animations are off under prefers-reduced-motion.
 */
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { usePrefersReducedMotion } from "../../hooks/useMotion";
import type { ActivityPoint, UsersPoint } from "../../utils/platformOverview";

const AXIS = { stroke: "#5a6480", fontSize: 11, tickLine: false, axisLine: false } as const;
const GRID = "#dfe5f1";
const tooltipStyle = {
  contentStyle: { background: "#ffffff", border: "1px solid #c5cfe3", borderRadius: 6, fontSize: 12, color: "#030a35", boxShadow: "0 2px 6px rgb(11 37 69 / 0.08)" },
  labelStyle: { color: "#030a35", fontWeight: 600 },
  itemStyle: { color: "#465068" },
  cursor: { fill: "rgba(11, 37, 69, 0.05)" },
};
const legendStyle = { fontSize: 11, color: "#465068", paddingTop: 8 };

const ACTIVITY_COLORS = { events: "#125bfe", organizations: "#1b7f5a" } as const;
const USER_COLORS = { users: "#125bfe", active: "#1b7f5a" } as const;

export function PlatformActivityChart({ data }: { data: ActivityPoint[] }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }} barGap={2}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="label" {...AXIS} minTickGap={16} />
        <YAxis {...AXIS} allowDecimals={false} />
        <Tooltip {...tooltipStyle} />
        <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
        <Bar dataKey="events" name="Administrative events" fill={ACTIVITY_COLORS.events} radius={[3, 3, 0, 0]} maxBarSize={16}
             isAnimationActive={!reduced} />
        <Bar dataKey="organizationsCreated" name="Organisations created" fill={ACTIVITY_COLORS.organizations} radius={[3, 3, 0, 0]}
             maxBarSize={16} isAnimationActive={!reduced} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export function UsersPerOrganizationChart({ data }: { data: UsersPoint[] }) {
  const reduced = usePrefersReducedMotion();
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }} barGap={2}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="label" {...AXIS} interval={0} minTickGap={4} />
        <YAxis {...AXIS} allowDecimals={false} />
        <Tooltip {...tooltipStyle}
                 labelFormatter={(_label, payload) => (payload?.[0]?.payload as UsersPoint | undefined)?.name ?? String(_label)} />
        <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
        <Bar dataKey="users" name="Users" fill={USER_COLORS.users} radius={[3, 3, 0, 0]} maxBarSize={18} isAnimationActive={!reduced} />
        <Bar dataKey="activeUsers" name="Active users" fill={USER_COLORS.active} radius={[3, 3, 0, 0]} maxBarSize={18}
             isAnimationActive={!reduced} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export default PlatformActivityChart;
