import type { FindingRecord, PageKey } from "../../types";
import { Button } from "../ui/Button";
import { Card, CardHeader } from "../ui/Card";
import { DemoNotice } from "../ui/DemoNotice";
import { SeverityBadge } from "../ui/SeverityBadge";
import { StatusBadge } from "../ui/StatusBadge";

interface RecentFindingsProps {
  findings: FindingRecord[];
  onNavigate: (page: PageKey) => void;
}

export function RecentFindings({ findings, onNavigate }: RecentFindingsProps) {
  return (
    <Card className="flex h-full flex-col">
      <CardHeader
        title="Recent Critical Findings"
        description="Highest-severity findings awaiting action"
        action={
          <div className="flex items-center gap-2">
            <DemoNotice compact />
            <Button size="sm" variant="ghost" onClick={() => onNavigate("vulnerabilities")}>
              View all
            </Button>
          </div>
        }
      />
      <ul className="flex-1 divide-y divide-border">
        {findings.map((finding) => (
          <li key={finding.id} className="px-5 py-3.5 hover:bg-surface-raised/50">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-text-main">{finding.title}</p>
                <p className="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs text-text-muted">
                  <span className="font-mono">{finding.asset}</span>
                  <span className="text-text-dim">·</span>
                  <span>{finding.module}</span>
                  <span className="text-text-dim">·</span>
                  <span className="font-mono text-text-dim">{finding.id}</span>
                </p>
              </div>
              <div className="flex shrink-0 flex-col items-end gap-1.5">
                <SeverityBadge severity={finding.severity} />
                <StatusBadge status={finding.status} />
              </div>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}
