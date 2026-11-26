/**
 * Static dashboard content. The synthetic statistics and scan rows that used
 * to live here were removed: the dashboard now reads GET /dashboard/summary.
 * What remains is the module catalogue (real integration status) and the
 * demo-notice text still used by a few labelled placeholders.
 */
import type { SecurityModule } from "../types";

export const DEMO_DATA_NOTICE =
  "Demo data. Values shown are synthetic placeholders, not scanner results.";

/**
 * Integration statuses are NOT demo data: they describe the backend as it is
 * (backend/app/scanners/registry.py). Integrated = adapter implemented and
 * tested; all five scanners (Nmap, ZAP, Nuclei, OpenAPI checks, MobSF) pass end
 * to end through the worker against the authorised lab (Phase 1, 2026-11-23).
 * Planned = registered, refuses to run.
 *
 * VAPT360 covers exactly four assessment categories: web application, API,
 * mobile application and network security. Cloud modules were retired.
 */
export const securityModules: SecurityModule[] = [
  {
    key: "web",
    name: "Web Security",
    description: "Baseline and passive scanning of authorized web applications through the egress proxy.",
    tools: "OWASP ZAP (passive baseline)",
    status: "Integrated",
  },
  {
    key: "api",
    name: "API Security",
    description: "OpenAPI specification import with endpoint inventory, offline specification checks, and allowlisted Nuclei baseline templates through the egress proxy.",
    tools: "OpenAPI checks + Nuclei",
    status: "Integrated",
  },
  {
    key: "mobile",
    name: "Mobile Security",
    description: "Static analysis of authorized Android APK uploads (iOS IPA is not supported in this release).",
    tools: "MobSF",
    status: "Integrated",
  },
  {
    key: "network",
    name: "Network Security",
    description: "Host discovery and service enumeration for approved hosts and ranges.",
    tools: "Nmap",
    status: "Integrated",
  },
];

// Severity distribution and recent findings now come from the findings API
// (src/hooks/useFindingsOverview.ts); no synthetic findings remain here.
