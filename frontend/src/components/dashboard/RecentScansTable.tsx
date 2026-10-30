import { Eye } from "lucide-react";
import type { PageKey, ScanRecord } from "../../types";
import { Button } from "../ui/Button";
import { Card, CardHeader } from "../ui/Card";
import { DemoNotice } from "../ui/DemoNotice";
import { StatusBadge } from "../ui/StatusBadge";

interface RecentScansTableProps {
  scans: ScanRecord[];
  onNavigate: (page: PageKey) => void;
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

export function RecentScansTable({ scans, onNavigate }: RecentScansTableProps) {
  return (
    <Card>
      <CardHeader
        title="Recent Scan Activity"
        description="Latest scan jobs across all projects"
        action={
          <div className="flex items-center gap-2">
            <DemoNotice compact />
            <Button size="sm" variant="ghost" onClick={() => onNavigate("scan-history")}>
              View all
            </Button>
          </div>
        }
      />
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
    </Card>
  );
}
