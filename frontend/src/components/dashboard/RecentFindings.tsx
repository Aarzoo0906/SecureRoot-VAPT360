import type { FindingRecord, PageKey } from "../../types";
import { Button } from "../ui/Button";
import { Card, CardHeader } from "../ui/Card";
import { SeverityBadge } from "../ui/SeverityBadge";
import { StatusBadge } from "../ui/StatusBadge";

interface RecentFindingsProps {
  findings: FindingRecord[];
  state: "loading" | "ready" | "error";
  errorMessage?: string;
  onNavigate: (page: PageKey) => void;
}

/** Live data from GET /api/v1/findings (active findings, most severe first). */
export function RecentFindings({ findings, state, errorMessage, onNavigate }: RecentFindingsProps) {
  return (
    <Card className="flex h-full flex-col">
      <CardHeader
        title="Recent Critical Findings"
        description="Highest-severity active findings from completed scans"
        action={
          <Button size="sm" variant="ghost" onClick={() => onNavigate("vulnerabilities")}>
            View all
          </Button>
        }
      />
      {state === "loading" && <p className="px-5 py-8 text-center text-xs text-text-muted">Loading findings…</p>}
      {state === "error" && (
        <p role="alert" className="px-5 py-8 text-center text-xs text-red-300">{errorMessage ?? "Could not load findings."}</p>
      )}
      {state === "ready" && findings.length === 0 && (
        <p className="px-5 py-8 text-center text-xs text-text-muted">No active findings. Completed scans populate this list.</p>
      )}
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
