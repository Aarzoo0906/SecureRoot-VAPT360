/**
 * Attack-path model for one finding: entry point → asset → service → weakness → impact.
 *
 * Every step is derived from fields the platform already records for the finding and
 * its asset. Nothing is inferred: a field that is missing produces an "unknown" step
 * that says what is missing, never a plausible default. The result describes how the
 * recorded weakness could be reached; it is not an observed exploit chain.
 * No React, no fetch (tested in attackPath.test.ts).
 */
import type { ApiSeverity } from "../services/findings.ts";

export type PathStepId = "entry" | "asset" | "service" | "weakness" | "impact";

export interface PathStep {
  id: PathStepId;
  /** Fixed step name ("Entry point"). */
  label: string;
  /** Main value, or what is missing. */
  title: string;
  /** Supporting lines, already human-readable. */
  details: string[];
  /** False when the platform holds no data for this step. */
  known: boolean;
}

export interface PathFinding {
  title: string;
  severity: ApiSeverity;
  location: string | null;
  cwe_id: string | null;
  cve_ids: string[];
  cvss_score: string | number | null;
  cvss_vector: string | null;
  asset: { name: string; asset_type: string; target: string };
}

/** Asset risk context; `null` when it could not be read (for example a viewer's 403). */
export interface PathAssetContext {
  exposure?: string | null;
  criticality?: string | null;
}

export interface AttackPath {
  steps: PathStep[];
  /** What an attacker needs, from the CVSS vector; empty when no vector is recorded. */
  preconditions: string[];
  /** Number of steps with no recorded data. */
  unknownCount: number;
}

const EXPOSURE: Record<string, { title: string; detail: string }> = {
  internet_facing: { title: "Internet", detail: "Asset is recorded as internet-facing" },
  internal: { title: "Internal network", detail: "Asset is recorded as internal" },
  isolated: { title: "Isolated segment", detail: "Asset is recorded as isolated" },
};

const titleCase = (value: string) => value.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());

// ---------------------------------------------------------------- CVSS vector

/** `CVSS:3.1/AV:N/AC:L` or a bare v2 vector → metric map; null when nothing parses. */
export function parseCvssVector(vector: string | null | undefined): Record<string, string> | null {
  if (!vector) return null;
  const metrics: Record<string, string> = {};
  for (const part of vector.trim().split("/")) {
    const [key, value, ...rest] = part.split(":");
    if (!key || !value || rest.length > 0 || key.toUpperCase() === "CVSS") continue;
    metrics[key.toUpperCase()] = value.toUpperCase();
  }
  return Object.keys(metrics).length > 0 ? metrics : null;
}

const LEVEL: Record<string, string> = { N: "None", L: "Low", H: "High", P: "Partial", C: "Complete" };
const level = (code: string | undefined) => (code ? LEVEL[code] ?? null : null);

const ATTACK_VECTOR: Record<string, string> = {
  N: "Network access to the service", A: "Access to an adjacent network", L: "Local access to the asset", P: "Physical access to the asset",
};
const PRIVILEGES: Record<string, string> = { N: "No account needed", L: "A low-privilege account", H: "A high-privilege account" };
const AUTHENTICATION: Record<string, string> = { N: "No authentication needed", S: "One authentication step", M: "Several authentication steps" };
const INTERACTION: Record<string, string> = { N: "No user interaction", R: "A user must take an action", P: "Passive user interaction", A: "Active user interaction" };
const COMPLEXITY: Record<string, string> = { L: "Low attack complexity", M: "Medium attack complexity", H: "High attack complexity" };

/** What the vector says an attacker needs, in reading order. Unknown codes are skipped, not guessed. */
export function preconditionsFromVector(metrics: Record<string, string> | null): string[] {
  if (!metrics) return [];
  return [
    ATTACK_VECTOR[metrics.AV], PRIVILEGES[metrics.PR], AUTHENTICATION[metrics.AU], INTERACTION[metrics.UI], COMPLEXITY[metrics.AC],
  ].filter((text): text is string => Boolean(text));
}

/** Confidentiality / integrity / availability lines (v2 and v3 use C/I/A, v4 uses VC/VI/VA). */
export function impactLines(metrics: Record<string, string> | null): string[] {
  if (!metrics) return [];
  const rows: [string, string | null][] = [
    ["Confidentiality", level(metrics.C ?? metrics.VC)],
    ["Integrity", level(metrics.I ?? metrics.VI)],
    ["Availability", level(metrics.A ?? metrics.VA)],
  ];
  return rows.filter(([, value]) => value !== null).map(([name, value]) => `${name}: ${value}`);
}

// ------------------------------------------------------------------- service

export interface ServiceLocation { title: string; details: string[] }

/** `10.20.0.5:443/tcp`, a URL, or free text → the service step. Null when no location is recorded. */
export function parseLocation(location: string | null | undefined): ServiceLocation | null {
  const text = location?.trim();
  if (!text) return null;
  const port = /^(.+):(\d{1,5})\/([a-z]+)$/i.exec(text);
  if (port) return { title: `Port ${port[2]}/${port[3].toLowerCase()}`, details: [`Host ${port[1]}`] };
  if (/^https?:\/\//i.test(text)) {
    try {
      const url = new URL(text);
      const path = url.pathname === "/" ? [] : [`Path ${url.pathname}`];
      return { title: `${url.protocol.replace(":", "").toUpperCase()} ${url.host}`, details: path };
    } catch { /* fall through: shown as recorded */ }
  }
  return { title: text, details: [] };
}

// ---------------------------------------------------------------------- path

const SEVERITY_NAME: Record<ApiSeverity, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational",
};

export function buildAttackPath(finding: PathFinding, asset: PathAssetContext | null): AttackPath {
  const metrics = parseCvssVector(finding.cvss_vector);
  const exposure = asset?.exposure ? EXPOSURE[asset.exposure] : undefined;

  const entry: PathStep = exposure
    ? { id: "entry", label: "Entry point", title: exposure.title, details: [exposure.detail], known: true }
    : {
        id: "entry", label: "Entry point", title: "Exposure not recorded", known: false,
        details: [asset === null ? "Asset context could not be read" : "Set the asset's exposure to complete this step"],
      };

  const assetStep: PathStep = {
    id: "asset", label: "Asset", title: finding.asset.name, known: true,
    details: [
      finding.asset.target,
      titleCase(finding.asset.asset_type),
      asset?.criticality ? `Criticality: ${titleCase(asset.criticality)}` : "Criticality not recorded",
    ],
  };

  const service = parseLocation(finding.location);
  const serviceStep: PathStep = service
    ? { id: "service", label: "Service", title: service.title, details: service.details, known: true }
    : { id: "service", label: "Service", title: "Location not recorded", details: ["The scanner did not report where the weakness was found"], known: false };

  const identifiers = [finding.cwe_id, ...finding.cve_ids].filter((id): id is string => Boolean(id));
  const weakness: PathStep = {
    id: "weakness", label: "Weakness", title: finding.title, known: true,
    details: identifiers.length > 0 ? identifiers : ["No CWE or CVE recorded"],
  };

  const score = finding.cvss_score === null || finding.cvss_score === "" ? null : String(finding.cvss_score);
  const cia = impactLines(metrics);
  const impact: PathStep = {
    id: "impact", label: "Impact", title: `${SEVERITY_NAME[finding.severity]} severity`, known: cia.length > 0,
    details: [
      ...(score ? [`CVSS ${score}`] : []),
      ...(cia.length > 0 ? cia : ["CVSS vector not recorded, so the affected properties are unknown"]),
    ],
  };

  const steps = [entry, assetStep, serviceStep, weakness, impact];
  return { steps, preconditions: preconditionsFromVector(metrics), unknownCount: steps.filter((step) => !step.known).length };
}
