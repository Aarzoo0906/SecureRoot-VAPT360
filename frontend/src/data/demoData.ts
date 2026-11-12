/**
 * SYNTHETIC DEMONSTRATION DATA.
 *
 * Everything in this file is placeholder content used to design the Day 2
 * dashboard. None of it comes from a scanner, database or API. It will be
 * replaced by backend data once the scan-job and statistics APIs exist;
 * findings already come from the API (Day 14).
 */
import type { OverviewStat, ScanRecord, SecurityModule } from "../types";

export const DEMO_DATA_NOTICE =
  "Demo data. Values shown are synthetic placeholders, not scanner results.";

export const overviewStats: OverviewStat[] = [
  {
    label: "Total Assets",
    value: 48,
    description: "Registered across 6 projects",
    trend: { value: "+4 this week", direction: "up" },
  },
  {
    label: "Total Scans",
    value: 126,
    description: "Across all assessment modules",
    trend: { value: "+11 this week", direction: "up" },
  },
  {
    label: "Open Vulnerabilities",
    value: 73,
    description: "Awaiting triage or remediation",
    trend: { value: "-6 this week", direction: "down" },
  },
  {
    label: "Critical Findings",
    value: 5,
    description: "Require immediate attention",
    trend: { value: "No change", direction: "flat" },
  },
];

/**
 * Integration statuses are NOT demo data: they describe the backend as it is
 * (backend/app/scanners/registry.py). Integrated = adapter implemented and
 * tested with a fake process, behind the egress proxy; no live scan of a real
 * target has been run yet. Planned = registered, refuses to run.
 */
export const securityModules: SecurityModule[] = [
  {
    key: "web",
    name: "Web Security",
    description: "Baseline and passive scanning of authorized web applications through the egress proxy.",
    tools: "OWASP ZAP + Nuclei",
    status: "Integrated",
  },
  {
    key: "api",
    name: "API Security",
    description: "Nuclei API checks are integrated; OpenAPI import and endpoint inventory are still to be built.",
    tools: "Nuclei (OpenAPI import pending)",
    status: "In Development",
  },
  {
    key: "mobile",
    name: "Mobile Security",
    description: "Static analysis of authorized APK uploads. IPA where supported.",
    tools: "MobSF",
    status: "Planned",
  },
  {
    key: "network",
    name: "Network Security",
    description: "Host discovery and service enumeration for approved hosts and ranges.",
    tools: "Nmap",
    status: "Integrated",
  },
  {
    key: "public-cloud",
    name: "Public Cloud",
    description: "Read-only cloud posture assessment.",
    tools: "Prowler",
    status: "Planned",
  },
  {
    key: "private-cloud",
    name: "Private Cloud",
    description: "Kubernetes posture scanning and VMware inventory via supported import workflows.",
    tools: "Kubescape / VMware",
    status: "Planned",
  },
];

export const recentScans: ScanRecord[] = [
  {
    id: "SCN-0126",
    project: "Acme Retail Portal",
    asset: "shop.acme-demo.test",
    assessmentType: "Web Security",
    startedAt: "2026-10-30 09:42",
    status: "Running",
    findings: null,
  },
  {
    id: "SCN-0125",
    project: "Acme Retail Portal",
    asset: "api.acme-demo.test/v2",
    assessmentType: "API Security",
    startedAt: "2026-10-30 08:15",
    status: "Completed",
    findings: 9,
  },
  {
    id: "SCN-0124",
    project: "Northwind Mobile",
    asset: "northwind-banking.apk",
    assessmentType: "Mobile Security",
    startedAt: "2026-10-29 17:03",
    status: "Completed",
    findings: 14,
  },
  {
    id: "SCN-0123",
    project: "Contoso Internal LAN",
    asset: "10.20.0.0/24",
    assessmentType: "Network Security",
    startedAt: "2026-10-29 14:30",
    status: "Failed",
    findings: null,
  },
  {
    id: "SCN-0122",
    project: "Fabrikam Cloud",
    asset: "AWS 123456789012",
    assessmentType: "Public Cloud",
    startedAt: "2026-10-29 11:10",
    status: "Queued",
    findings: null,
  },
  {
    id: "SCN-0121",
    project: "Fabrikam Cloud",
    asset: "k8s-prod-cluster",
    assessmentType: "Private Cloud",
    startedAt: "2026-10-28 16:48",
    status: "Cancelled",
    findings: null,
  },
];

// Severity distribution and recent findings now come from the findings API
// (src/hooks/useFindingsOverview.ts); no synthetic findings remain here.
