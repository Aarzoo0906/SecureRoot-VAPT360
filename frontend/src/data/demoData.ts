/**
 * SYNTHETIC DEMONSTRATION DATA.
 *
 * Everything in this file is placeholder content used to design the Day 2
 * dashboard. None of it comes from a scanner, database or API. It will be
 * replaced by backend data once the scan-job and findings APIs exist.
 */
import type {
  FindingRecord,
  OverviewStat,
  ScanRecord,
  SecurityModule,
  SeverityCount,
} from "../types";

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
 * Integration statuses are deliberately truthful: no scanner has been
 * connected yet. Scanner adapters start on Day 11 of the roadmap.
 */
export const securityModules: SecurityModule[] = [
  {
    key: "web",
    name: "Web Security",
    description: "Baseline and passive scanning of authorized web applications.",
    tools: "ZAP + Nuclei",
    status: "Not configured",
  },
  {
    key: "api",
    name: "API Security",
    description: "OpenAPI import, endpoint inventory and approved baseline checks.",
    tools: "OpenAPI + ZAP",
    status: "Not configured",
  },
  {
    key: "mobile",
    name: "Mobile Security",
    description: "Static analysis of authorized APK uploads. IPA where supported.",
    tools: "MobSF",
    status: "Not configured",
  },
  {
    key: "network",
    name: "Network Security",
    description: "Host discovery and service enumeration for approved IP ranges.",
    tools: "Nmap",
    status: "Not configured",
  },
  {
    key: "public-cloud",
    name: "Public Cloud",
    description: "Read-only AWS posture assessment. Azure and GCP are preview only.",
    tools: "Prowler",
    status: "Not configured",
  },
  {
    key: "private-cloud",
    name: "Private Cloud",
    description: "Kubernetes posture scanning and VMware inventory or imported results.",
    tools: "Kubescape / VMware",
    status: "Preview",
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

export const severityDistribution: SeverityCount[] = [
  { severity: "Critical", count: 5 },
  { severity: "High", count: 18 },
  { severity: "Medium", count: 27 },
  { severity: "Low", count: 23 },
  { severity: "Informational", count: 41 },
];

export const recentFindings: FindingRecord[] = [
  {
    id: "VULN-0412",
    title: "SQL injection in product search parameter",
    asset: "shop.acme-demo.test",
    severity: "Critical",
    module: "Web Security",
    status: "Open",
  },
  {
    id: "VULN-0409",
    title: "Broken object level authorization on /orders/{id}",
    asset: "api.acme-demo.test/v2",
    severity: "Critical",
    module: "API Security",
    status: "In Review",
  },
  {
    id: "VULN-0405",
    title: "Hardcoded API key in application resources",
    asset: "northwind-banking.apk",
    severity: "High",
    module: "Mobile Security",
    status: "Confirmed",
  },
  {
    id: "VULN-0398",
    title: "S3 bucket allows public read access",
    asset: "AWS 123456789012",
    severity: "Critical",
    module: "Public Cloud",
    status: "Open",
  },
  {
    id: "VULN-0391",
    title: "Privileged container running in default namespace",
    asset: "k8s-prod-cluster",
    severity: "High",
    module: "Private Cloud",
    status: "Open",
  },
];
