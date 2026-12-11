import type { ApiFindingStatus, ApiSeverity } from "../services/findings";
import type { FindingStatus, Severity } from "../types";

/** API enum values -> display labels used by the existing badges. */
export const severityLabel: Record<ApiSeverity, Severity> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Informational",
};

/** `open` is stored in the database; analysts see it as "New". */
export const statusLabel: Record<ApiFindingStatus, FindingStatus> = {
  open: "New",
  confirmed: "Confirmed",
  in_progress: "In Progress",
  resolved: "Resolved",
  accepted_risk: "Accepted Risk",
  false_positive: "False Positive",
};

export const scannerLabel: Record<string, string> = {
  "nmap-discovery": "Nmap",
  "zap-baseline": "OWASP ZAP",
  "nuclei-api": "Nuclei",
  "openapi-checks": "OpenAPI checks",
  "sbom-analysis": "SBOM vulnerability analysis",
};

/** Adapters that can produce findings today (filter options). */
export const FINDING_SCANNERS = ["nmap-discovery", "zap-baseline", "nuclei-api", "openapi-checks"] as const;

export const formatDateTime = (iso: string | null | undefined): string => {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString(undefined, { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
};

export const shortId = (id: string): string => id.slice(0, 8);
