/** Endpoint inventory rows (documentation only; never scan targets). */
import type { InventoryRow } from "../../services/specifications";
import { inventoryRowKey, methodTone, securityLabel } from "../../utils/specifications";
import { Table, type Column } from "../ui/Table";

const TONE = { ok: "text-success-fg", warn: "text-warning-fg", dim: "text-text-dim" } as const;

export function InventoryTable({ rows, dense = false }: { rows: InventoryRow[]; dense?: boolean }) {
  if (rows.length === 0) return <p className="mt-1 text-xs text-text-dim">No operations in this document.</p>;
  const columns: Column<InventoryRow, "method" | "path" | "operation" | "params" | "responses" | "security">[] = [
    { key: "method", header: "Method", className: "font-mono text-[11px]", render: (r) => <span className={methodTone[r.method] ?? ""}>{r.method}</span> },
    { key: "path", header: "Path", className: "max-w-sm", render: (r) => <><span className="break-all font-mono text-[11px] text-text-main">{r.path}</span>{r.deprecated && <span className="ml-2 rounded-full border border-warning/40 px-1.5 text-[10px] text-warning-fg">deprecated</span>}</> },
    { key: "operation", header: "Operation", hideBelow: "md", className: "max-w-xs text-text-muted", render: (r) => <><p className="truncate font-mono text-[11px]">{r.operation_id ?? "—"}</p>{r.summary && <p className="truncate text-[11px] text-text-dim">{r.summary}</p>}</> },
    { key: "params", header: "Params / body", hideBelow: "lg", className: "whitespace-nowrap text-text-muted", render: (r) => `${r.parameter_count}${r.request_body ? " + body" : ""}` },
    { key: "responses", header: "Responses", hideBelow: "lg", className: "font-mono text-[11px] text-text-muted", render: (r) => r.responses.join(", ") || "—" },
    { key: "security", header: "Security", render: (r) => <span className={`text-[11px] ${TONE[securityLabel[r.security].tone]}`}>{securityLabel[r.security].label}</span> },
  ];
  return <Table rows={rows} columns={columns} rowKey={inventoryRowKey} caption="Endpoint inventory" dense={dense} />;
}
