import type { Severity } from "../types";

/** Shared badge and bar colour classes for each severity level. */
export const severityStyles: Record<Severity, { badge: string; bar: string }> = {
  Critical: { badge: "bg-critical/15 text-red-300 ring-critical/40", bar: "bg-critical" },
  High: { badge: "bg-high/15 text-orange-300 ring-high/40", bar: "bg-high" },
  Medium: { badge: "bg-medium/15 text-amber-300 ring-medium/40", bar: "bg-medium" },
  Low: { badge: "bg-low/15 text-blue-300 ring-low/40", bar: "bg-low" },
  Informational: { badge: "bg-info/15 text-slate-300 ring-info/40", bar: "bg-info" },
};
