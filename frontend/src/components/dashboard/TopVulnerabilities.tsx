/** Top vulnerabilities (GET /dashboard/top-vulnerabilities): grouped by title and CWE. */
import { useResource } from "../../hooks/useResource";
import { getTopVulnerabilities, type TopVulnerability } from "../../services/dashboard";
import { isApiSeverity, severityName } from "../../utils/severity";
import { SeverityBadge } from "../ui/SeverityBadge";
import { Table, type Column } from "../ui/Table";
import { Widget, WidgetBody } from "./Widget";
import type { WidgetQueryProps } from "./widgetState";

const columns: Column<TopVulnerability>[] = [
  { key: "title", header: "Vulnerability", className: "min-w-[14rem] max-w-[22rem] text-text-main",
    render: (v) => <span className="line-clamp-2" title={v.title}>{v.title}</span> },
  { key: "cwe", header: "CWE", className: "whitespace-nowrap font-mono text-text-muted",
    render: (v) => v.cwe_id ?? <span className="text-text-dim">—</span> },
  { key: "severity", header: "Severity", className: "whitespace-nowrap",
    render: (v) => (isApiSeverity(v.severity) ? <SeverityBadge severity={severityName[v.severity]} /> : v.severity) },
  { key: "findings", header: "Findings", align: "right", render: (v) => v.findings.toLocaleString("en-US") },
  { key: "occurrences", header: "Occurrences", align: "right", render: (v) => v.occurrences.toLocaleString("en-US") },
  { key: "assets", header: "Assets", align: "right", render: (v) => v.affected_assets.toLocaleString("en-US") },
];

export function TopVulnerabilities({ query, queryKey, onOpen }: WidgetQueryProps & { onOpen: () => void }) {
  const top = useResource(`dash-top:${queryKey}`, (signal) => getTopVulnerabilities(query, 10, signal));
  return (
    <Widget title="Top Vulnerabilities" description="Most widespread issues in the selected filters">
      <WidgetBody state={top.state} onRetry={top.reload} isEmpty={(rows) => rows.length === 0}
                  emptyTitle="No vulnerabilities recorded"
                  emptyText="Nothing matches the selected range and filters.">
        {(rows) => <Table rows={rows} columns={columns} rowKey={(v) => `${v.title}:${v.cwe_id ?? ""}:${v.severity}`} dense
                          caption="Top vulnerabilities by number of findings" onRowClick={onOpen} />}
      </WidgetBody>
    </Widget>
  );
}
