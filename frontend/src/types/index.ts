/** Shared domain types for the VAPT360 frontend. */

export type ScanStatus =
  | "Queued"
  | "Running"
  | "Completed"
  | "Failed"
  | "Cancelled";

export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";

/** Display labels. The API stores `open` for "New"; see utils/findings.ts. */
export type FindingStatus =
  | "New"
  | "Confirmed"
  | "In Progress"
  | "Resolved"
  | "Accepted Risk"
  | "False Positive";

export type ModuleKey =
  | "web"
  | "api"
  | "mobile"
  | "network";

/**
 * Truthful integration state for a scanner module.
 * Integrated = adapter implemented and tested against a fake process; In Development = partly
 * wired; Planned = registered, refuses to run; Import Support = results import only.
 */
export type IntegrationStatus = "Integrated" | "In Development" | "Planned" | "Import Support" | "Not configured" | "Preview" | "Connected";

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
  /** "—" when the caller may not see the figure (never a fabricated 0). */
  value: number | string;
  description: string;
  trend?: { value: string; direction: "up" | "down" | "flat" };
}

/** Public pages: not in the sidebar, reachable while signed out. */
export type PublicPageKey = "home" | "login" | "register" | "forgot-password" | "reset-password" | "accept-invitation";

/** Organisation administration (Organisation Admin only). */
/** "notification-channels": outbound notifications (optional module "notifications"). */
export type OrganisationPageKey = "organization-profile" | "organization-users" | "audit-activity" | "notification-channels";

/** Platform operation (Super Admin only; no tenant data). */
export type PlatformPageKey = "platform-overview" | "platform-organizations" | "platform-audit" | "system-health";

/** SBOM Management (optional module "sbom"; shown only while the backend reports it enabled). */
/** "sbom-vulnerabilities": Phase 2A project vulnerability analysis (optional module "sbom-vulnerabilities"). */
/** "sbom-vex": Phase 2B VEX documents, statements and analyst review (optional module "sbom-vex"). */
export type SbomPageKey = "sbom-overview" | "sbom-documents" | "sbom-inventory" | "sbom-components" | "sbom-dependencies"
  | "sbom-vulnerabilities" | "sbom-vex";

/** Container Security (optional module "container-scanning", Phase 3). */
export type ContainerPageKey = "container-images" | "container-registries";

/** Identifiers for every routable page (sidebar pages plus the public ones). */
export type PageKey =
  | PublicPageKey
  | OrganisationPageKey
  | PlatformPageKey
  | SbomPageKey
  | ContainerPageKey
  | "dashboard"
  | "clients"
  | "projects"
  | "assets"
  | "authorizations"
  | "scan-center"
  | "web-security"
  | "api-security"
  | "mobile-security"
  | "network-security"
  | "vulnerabilities"
  | "scan-history"
  | "reports"
  | "settings";
