import { Boxes, CalendarDays, Radar, ShieldAlert, Siren } from "lucide-react";
import { RecentFindings } from "../components/dashboard/RecentFindings";
import { RecentScansTable } from "../components/dashboard/RecentScansTable";
import { SecurityModuleCard } from "../components/dashboard/SecurityModuleCard";
import { SeverityOverview } from "../components/dashboard/SeverityOverview";
import { StatCard } from "../components/dashboard/StatCard";
import { DemoNotice } from "../components/ui/DemoNotice";
import {
  overviewStats,
  recentFindings,
  recentScans,
  securityModules,
  severityDistribution,
} from "../data/demoData";
import type { PageKey } from "../types";

interface DashboardProps {
  onNavigate: (page: PageKey) => void;
}

const statIcons = [Boxes, Radar, ShieldAlert, Siren] as const;
const statAccents = ["primary", "secondary", "warning", "critical"] as const;

const formatReportingPeriod = (date: Date) => {
  const start = new Date(date);
  start.setDate(date.getDate() - 29);
  const fmt = (d: Date) =>
    d.toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric" });
  return `${fmt(start)} – ${fmt(date)}`;
};

export function Dashboard({ onNavigate }: DashboardProps) {
  const today = new Date();

  return (
    <div className="space-y-6">
      {/* Welcome */}
      <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">
            Security Overview
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-text-muted">
            Monitor assessment activity, security findings and asset exposure across your
            projects.
          </p>
        </div>
        <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-card px-3 py-2 text-xs text-text-muted">
          <CalendarDays className="h-4 w-4 text-text-dim" aria-hidden="true" />
          <span>
            Reporting period:{" "}
            <span className="text-text-main">{formatReportingPeriod(today)}</span>
          </span>
        </div>
      </div>

      <DemoNotice />

      {/* Overview statistics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {overviewStats.map((stat, index) => (
          <StatCard
            key={stat.label}
            stat={stat}
            icon={statIcons[index]}
            accent={statAccents[index]}
          />
        ))}
      </div>

      {/* Security assessment modules */}
      <section aria-labelledby="modules-heading">
        <div className="mb-3 flex items-end justify-between">
          <div>
            <h3 id="modules-heading" className="text-sm font-semibold text-text-main">
              Security Assessment Modules
            </h3>
            <p className="text-xs text-text-muted">
              Integration status reflects what is actually connected and tested.
            </p>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {securityModules.map((module) => (
            <SecurityModuleCard key={module.key} module={module} onNavigate={onNavigate} />
          ))}
        </div>
      </section>

      {/* Scan activity */}
      <RecentScansTable scans={recentScans} onNavigate={onNavigate} />

      {/* Severity + findings */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-5">
        <div className="xl:col-span-2">
          <SeverityOverview distribution={severityDistribution} />
        </div>
        <div className="xl:col-span-3">
          <RecentFindings findings={recentFindings} onNavigate={onNavigate} />
        </div>
      </div>
    </div>
  );
}
