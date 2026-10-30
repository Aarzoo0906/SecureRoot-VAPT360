import type { Severity } from "../../types";
import { severityStyles } from "../../utils/severity";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ring-1 ring-inset ${severityStyles[severity].badge}`}
    >
      {severity}
    </span>
  );
}
