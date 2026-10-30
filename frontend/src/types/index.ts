/** Shared domain types for the VAPT360 frontend. */

export type ScanStatus =
  | "Queued"
  | "Running"
  | "Completed"
  | "Failed"
  | "Cancelled";

export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";

export type FindingStatus =
  | "Open"
  | "In Review"
  | "Confirmed"
  | "False Positive"
  | "Resolved";

export type ModuleKey =
  | "web"
  | "api"
  | "mobile"
  | "network"
  | "public-cloud"
  | "private-cloud";

/** Truthful integration state for a scanner module. */
export type IntegrationStatus = "Not configured" | "Preview" | "Connected";

export interface SecurityModule {
  key: ModuleKey;
  name: string;
  description: string;
  tools: string;
  status: IntegrationStatus;
}

export interface ScanRecord {
  id: string;
  project: string;
  asset: string;
  assessmentType: string;
  startedAt: string;
  status: ScanStatus;
  findings: number | null;
}

export interface FindingRecord {
  id: string;
  title: string;
  asset: string;
  severity: Severity;
  module: string;
  status: FindingStatus;
}

export interface SeverityCount {
  severity: Severity;
  count: number;
}

export interface OverviewStat {
  label: string;
  value: number;
  description: string;
  trend?: { value: string; direction: "up" | "down" | "flat" };
}

/** Identifiers for every page reachable from the sidebar. */
export type PageKey =
  | "dashboard"
  | "clients"
  | "projects"
  | "assets"
  | "scan-center"
  | "web-security"
  | "api-security"
  | "mobile-security"
  | "network-security"
  | "public-cloud"
  | "private-cloud"
  | "vulnerabilities"
  | "scan-history"
  | "reports"
  | "settings";
