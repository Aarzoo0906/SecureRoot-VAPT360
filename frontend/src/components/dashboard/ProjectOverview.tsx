/** Project overview (GET /dashboard/projects): one row per visible project. */
import { useResource } from "../../hooks/useResource";
import { getProjectRisk, type ProjectRisk } from "../../services/dashboard";
import { scoreTone } from "../../utils/dashboardData";
import { formatDateTime } from "../../utils/findings";
import { Table, type Column } from "../ui/Table";
import { Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

const scoreClass = { good: "text-success-fg", fair: "text-low-fg", poor: "text-high-fg", bad: "text-critical-fg" } as const;
const num = (n: number) => n.toLocaleString("en-US");

const restricted = <span className="text-text-dim" title="Not available for your role">—</span>;

/** The server sends 0 / null for viewers' scan figures; show a dash, not a zero. */
const buildColumns = (operational: boolean): Column<ProjectRisk>[] => [
  { key: "project", header: "Project", className: "min-w-[12rem]",
    render: (p) => (
      <span className="block">
        <span className="block truncate font-medium text-text-main">{p.project_name}</span>
        <span className="block truncate text-[11px] text-text-dim">{p.client_name}</span>
      </span>
    ) },
  { key: "assets", header: "Assets", align: "right", render: (p) => num(p.assets) },
  { key: "scans", header: "Scans", align: "right", render: (p) => (operational ? num(p.scans) : restricted) },
  { key: "open", header: "Open", align: "right", render: (p) => num(p.open_findings) },
  { key: "critical", header: "Critical", align: "right", className: "text-critical-fg", render: (p) => num(p.critical) },
  { key: "high", header: "High", align: "right", className: "text-high-fg", render: (p) => num(p.high) },
  { key: "last", header: "Last scan", className: "whitespace-nowrap text-text-muted", render: (p) => (operational ? formatDateTime(p.last_scan_at) : restricted) },
  { key: "score", header: "Score", align: "right",
    render: (p) => <span className={`font-semibold ${scoreClass[scoreTone(p.security_score)]}`}>{p.security_score.toLocaleString("en-US", { maximumFractionDigits: 1 })}</span> },
];

interface ProjectOverviewProps extends WidgetQueryProps {
  onOpenProject: (id: string) => void;
  /** False for viewers (summary operational fields are null). */
  operational: boolean;
}

export function ProjectOverview({ query, queryKey, onOpenProject, operational }: ProjectOverviewProps) {
  const projects = useResource(`dash-projects:${queryKey}`, (signal) => getProjectRisk(query, signal));
  return (
    <Widget title="Project Overview" description="Assets, scans, active findings and score per project">
      <WidgetBody state={projects.state} onRetry={projects.reload} isEmpty={(rows) => rows.length === 0}
                  emptyTitle="No projects to show"
                  emptyText="You are not a member of any project in this organisation yet, or none match the filters.">
        {(rows) => <Table rows={rows} columns={buildColumns(operational)} rowKey={(p) => p.project_id} dense caption="Projects with their risk figures"
                          onRowClick={(p) => onOpenProject(p.project_id)} />}
      </WidgetBody>
    </Widget>
  );
}
