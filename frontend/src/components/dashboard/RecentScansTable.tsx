import { Eye } from "lucide-react";
import type { PageKey, ScanRecord } from "../../types";
import { Button } from "../ui/Button";
import { Card, CardHeader } from "../ui/Card";
import { DemoNotice } from "../ui/DemoNotice";
import { StatusBadge } from "../ui/StatusBadge";

interface RecentScansTableProps {
  scans: ScanRecord[];
  onNavigate: (page: PageKey) => void;
  /** When set, `scans` are real jobs of this project and the demo label is dropped. */
  live?: { projectName: string | null; state: "loading" | "ready" | "error"; errorMessage?: string };
}

const columns = [
  "Scan ID",
  "Project",
  "Asset",
  "Assessment Type",
  "Started At",
  "Status",
  "Findings",
  "Action",
];

export function RecentScansTable({ scans, onNavigate, live }: RecentScansTableProps) {
  return (
    <Card>
      <CardHeader
        title="Recent Scan Activity"
        description={live ? `Latest scan jobs of ${live.projectName ?? "the selected project"} (from the API)` : "Demonstration rows — select a project to see its real scan jobs"}
        action={
          <div className="flex items-center gap-2">
            {!live && <DemoNotice compact />}
            <Button size="sm" variant="ghost" onClick={() => onNavigate("scan-history")}>
              View all
            </Button>
          </div>
        }
      />
      {live?.state === "loading" && <p className="px-5 py-6 text-center text-xs text-text-muted" role="status">Loading scan jobs…</p>}
      {live?.state === "error" && <p className="px-5 py-3 text-xs text-red-300" role="alert">{live.errorMessage}</p>}
      {live?.state === "ready" && scans.length === 0 && <p className="px-5 py-6 text-center text-xs text-text-muted">No scan jobs in this project yet.</p>}
      {(!live || (live.state === "ready" && scans.length > 0)) && (
      <div className="overflow-x-auto">
        <table className="w-full min-w-[840px] text-left text-sm">
          <thead>
            <tr className="border-b border-border text-[11px] uppercase tracking-wide text-text-dim">
              {columns.map((column) => (
                <th key={column} scope="col" className="px-5 py-2.5 font-medium">
                  {column}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {scans.map((scan) => (
              <tr key={scan.id} className="hover:bg-surface-raised/50">
                <td className="px-5 py-3 font-mono text-xs text-text-muted">{scan.id}</td>
                <td className="px-5 py-3 text-text-main">{scan.project}</td>
                <td className="px-5 py-3 font-mono text-xs text-text-muted">{scan.asset}</td>
                <td className="px-5 py-3 text-text-muted">{scan.assessmentType}</td>
                <td className="px-5 py-3 whitespace-nowrap text-text-muted">{scan.startedAt}</td>
                <td className="px-5 py-3">
                  <StatusBadge status={scan.status} />
                </td>
                <td className="px-5 py-3 tabular-nums text-text-main">
                  {scan.findings ?? <span className="text-text-dim">—</span>}
                </td>
                <td className="px-5 py-3">
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={<Eye className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => onNavigate("scan-history")}
                  >
                    View
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      )}
    </Card>
  );
}
