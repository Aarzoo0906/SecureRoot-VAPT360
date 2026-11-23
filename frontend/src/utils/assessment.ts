/**
 * Scanner descriptors for the Web (OWASP ZAP baseline) and API (Nuclei)
 * assessment pages — Day 22. Everything here is a *description* of what the
 * backend does, read from `backend/app/scanners/web/zap_baseline.py`,
 * `zap_client.py`, `zap_results.py`, `backend/app/scanners/api/nuclei.py`,
 * `nuclei_results.py` and `backend/scanner-templates/nuclei/README.md`.
 * Nothing in this file is sent to the server except the job body built by
 * `submissionBody()` (`{asset_id, profile_id}`): no scanner option, template,
 * tag, header or flag is ever user-controllable from the UI.
 */
import type { Asset, AssetType, ScanModule } from "../services/assets";
import type { AuditEvent } from "../services/auditEvents";
import type { CurrentUser } from "../services/auth";
import type { FindingListParams } from "../services/findings";
import type { ScanJob, ScanJobCreate } from "../services/scanJobs";
import type { ScanProfile } from "../services/scanProfiles";

export type ScannerKey = "zap" | "nuclei" | "openapi";

export interface ConfigRow { label: string; value: string; note: string }

export interface RunSummary {
  outcome: "completed" | "failed" | "timed_out";
  occurredAt: string;
  detail: string;
  /** Label → value pairs taken verbatim from the audit metadata keys the adapter writes. */
  facts: { label: string; value: string }[];
  /** Nuclei only: `target_response_observed`; null when the key is absent. */
  targetResponseObserved: boolean | null;
}

export interface ScannerDescriptor {
  key: ScannerKey;
  /** Sidebar page the scanner lives on. */
  page: "web-security" | "api-security";
  title: string;
  shortName: string;
  module: ScanModule;
  scanner: string;              // adapter id as stored on jobs/profiles
  profileKey: string;           // seeded profile key
  assetTypes: readonly AssetType[];
  tagline: string;
  /** What the run actually does, in order. */
  behaviour: readonly string[];
  /** Fixed by the platform; not user-controllable. */
  restrictions: readonly string[];
  /** Verbatim product warnings shown on the page and in the confirmation. */
  warnings: readonly string[];
  /** Results-section wording. */
  resultsNote: string;
  describeConfig: (config: Record<string, unknown>) => ConfigRow[];
  /** Metadata keys (and labels) the adapter writes to `execution.completed`. */
  summaryKeys: readonly { key: string; label: string }[];
}

// --------------------------------------------------------------------------
// ZAP baseline (zap-baseline, module web, web_application)
// --------------------------------------------------------------------------
export const ZAP_CRAWL_WARNING =
  "ZAP Baseline crawls the asset's origin subtree, not just its homepage. Confirm that the complete origin subtree is included in the approved assessment scope.";
export const ZAP_PASSIVE_NOTE =
  "Passive scanning only. This workflow does not perform active exploitation or authenticated scanning.";
export const WORKER_TARGET_NOTE =
  "Private, loopback and internal targets are refused by the worker when the job starts (and by the egress proxy for every request). Queueing succeeds first; such a job then fails with 'unsupported target' before anything is scanned.";

/** `ZapBaselineConfig` (closed schema): bounds copied from the backend. */
export const ZAP_LIMITS = { max_depth: [1, 5], spider_max_children: [1, 50], spider_max_minutes: [1, 10], max_alerts: [1, 2000], max_duration_minutes: [5, 60] } as const;

export function describeZapConfig(config: Record<string, unknown>): ConfigRow[] {
  const num = (k: keyof typeof ZAP_LIMITS, dflt: number) => (typeof config[k] === "number" ? (config[k] as number) : dflt);
  const rows: ConfigRow[] = [
    { label: "Mode", value: "Passive", note: "the only mode the adapter accepts; ZAP's active scanner is unreachable from the client" },
    { label: "Crawl depth", value: String(num("max_depth", 3)), note: `spider maxDepth (allowed ${ZAP_LIMITS.max_depth[0]}–${ZAP_LIMITS.max_depth[1]})` },
    { label: "Children per node", value: String(num("spider_max_children", 10)), note: `spider maxChildren (allowed up to ${ZAP_LIMITS.spider_max_children[1]})` },
    { label: "Crawl time", value: `${num("spider_max_minutes", 2)} min`, note: `spider maxDuration (allowed up to ${ZAP_LIMITS.spider_max_minutes[1]} min)` },
    { label: "Alert cap", value: String(num("max_alerts", 500)), note: `alerts read from ZAP, at most ${ZAP_LIMITS.max_alerts[1]}` },
    { label: "Follow redirects", value: config.follow_redirects === false ? "No" : "Yes", note: "informational; the spider stays inside the origin context either way" },
    { label: "Maximum duration", value: `${num("max_duration_minutes", 20)} min`, note: `deadline for spider + passive scan together (allowed ${ZAP_LIMITS.max_duration_minutes[0]}–${ZAP_LIMITS.max_duration_minutes[1]})` },
  ];
  for (const [k, v] of Object.entries(config)) {
    if (k in ZAP_LIMITS || k === "mode" || k === "follow_redirects") continue;
    rows.push({ label: k.replace(/_/g, " "), value: Array.isArray(v) ? v.join(", ") : String(v), note: "additional profile key (shown as stored)" });
  }
  return rows;
}

export const ZAP_DESCRIPTOR: ScannerDescriptor = {
  key: "zap", page: "web-security", title: "OWASP ZAP baseline", shortName: "ZAP", module: "web", scanner: "zap-baseline", profileKey: "web-passive",
  assetTypes: ["web_application"],
  tagline: "Bounded spider plus passive checks of one approved web application, through an internal ZAP daemon.",
  behaviour: [
    "Creates a ZAP context limited to the asset's origin and runs the traditional spider with subtreeOnly, within the configured depth, children and time limits.",
    "The crawler may discover many URLs under that origin subtree.",
    "Waits for ZAP's passive scanner to inspect every response the spider received.",
    "Reads the alerts for the origin, normalises them into findings, then deletes the alerts and the context (best effort).",
    "False-positive alerts and alerts outside the origin are dropped; evidence text is redacted and bounded.",
    "Findings are persisted by the standard finding-ingestion workflow and appear on the Vulnerabilities page.",
  ],
  restrictions: [
    "No active scanning: the ZAP client refuses the ascan component outright.",
    "No authentication, forced user, scripts, breakpoints or replacer components (refused by the client).",
    "No AJAX spider, no API-definition import, no custom headers.",
    "Spider limits: depth 1–5, up to 50 children per node, up to 10 minutes; overall deadline 5–60 minutes.",
    "All ZAP traffic leaves only through the scanner egress proxy (public destinations, ports 80/443); ZAP has no other route.",
    "Requires ZAP 2.14 or newer; the API key is required and never leaves the worker.",
    "Execution statistics (URLs found, alerts kept/dropped) are recorded in the audit log, visible to administrators only.",
  ],
  warnings: [ZAP_CRAWL_WARNING, ZAP_PASSIVE_NOTE, WORKER_TARGET_NOTE],
  resultsNote: "ZAP alerts become findings through the standard ingestion workflow (false positives and off-origin alerts dropped, evidence redacted). Findings are linked to the asset and the scanner, not to one job; open a finding to see its occurrences per scan job.",
  describeConfig: describeZapConfig,
  summaryKeys: [
    { key: "urls_found", label: "URLs found by the spider" }, { key: "alerts_total", label: "Alerts returned" }, { key: "alerts_kept", label: "Alerts kept" },
    { key: "dropped_out_of_scope", label: "Dropped: off-origin" }, { key: "dropped_false_positive", label: "Dropped: false positive" }, { key: "dropped_duplicate", label: "Dropped: duplicate" },
    { key: "alerts_truncated", label: "Alert list truncated" }, { key: "zap_version", label: "ZAP version" }, { key: "finding_count", label: "Findings reported" },
  ],
};

// --------------------------------------------------------------------------
// Nuclei (nuclei-api, module api, api)
// --------------------------------------------------------------------------
export const NUCLEI_VERSION = "3.11.1";
export const NUCLEI_TEMPLATES_RELEASE = "v10.5.1";
export const NUCLEI_ENABLED_TEMPLATES: readonly { file: string; label: string; requests: string }[] = [
  { file: "http/misconfiguration/http-missing-security-headers.yaml", label: "Missing security headers", requests: "1 GET, same-host redirects only" },
  { file: "http/technologies/tech-detect.yaml", label: "Technology detection", requests: "1 GET, regex matchers" },
  { file: "http/miscellaneous/options-method.yaml", label: "OPTIONS method", requests: "1 OPTIONS, Allow header" },
];
export const NUCLEI_DISABLED_TEMPLATES: readonly { file: string; label: string }[] = [
  { file: "ssl/tls-version.yaml", label: "TLS versions" }, { file: "ssl/expired-ssl.yaml", label: "Expired certificate" },
  { file: "ssl/self-signed-ssl.yaml", label: "Self-signed certificate" }, { file: "ssl/weak-cipher-suites.yaml", label: "Weak cipher suites" },
];
export const NUCLEI_TLS_DISABLED_REASON =
  "The four TLS templates are vendored and checksum-verified but disabled: Nuclei's SSL protocol dials the target directly and does not honour the configured egress proxy, so from the worker they could never reach a target.";
export const NUCLEI_ZERO_WARNING =
  "Zero findings do not mean the API is secure. The scanner may not have observed a target response, and only the approved enabled template set is evaluated.";
export const NUCLEI_MAX_RUNTIME_MINUTES = 15;
export const NUCLEI_LIMITS = { max_requests_per_second: [1, 5], request_timeout_seconds: [1, 10], max_findings: [1, 500], max_duration_minutes: [5, 60] } as const;

export function describeNucleiConfig(config: Record<string, unknown>): ConfigRow[] {
  const num = (k: keyof typeof NUCLEI_LIMITS, dflt: number) => (typeof config[k] === "number" ? (config[k] as number) : dflt);
  const minutes = num("max_duration_minutes", 10);
  const rows: ConfigRow[] = [
    { label: "Mode", value: "Passive", note: "the only mode the adapter accepts" },
    { label: "Template set", value: `baseline-headers (${NUCLEI_ENABLED_TEMPLATES.length} templates)`, note: NUCLEI_ENABLED_TEMPLATES.map((t) => t.label).join(", ") + " — the only selectable set" },
    { label: "Request rate", value: `${num("max_requests_per_second", 2)} / s`, note: `nuclei -rate-limit (allowed ${NUCLEI_LIMITS.max_requests_per_second[0]}–${NUCLEI_LIMITS.max_requests_per_second[1]}); one template and one host at a time` },
    { label: "Request timeout", value: `${num("request_timeout_seconds", 5)} s`, note: `nuclei -timeout (allowed up to ${NUCLEI_LIMITS.request_timeout_seconds[1]} s); no retries` },
    { label: "Finding cap", value: String(num("max_findings", 100)), note: `matches kept per run, at most ${NUCLEI_LIMITS.max_findings[1]}` },
    { label: "Spec source", value: String(config.spec_source ?? "asset_attribute"), note: "informational only; no specification is read or imported by this adapter" },
    { label: "Maximum duration", value: `${Math.min(minutes, NUCLEI_MAX_RUNTIME_MINUTES)} min`, note: minutes > NUCLEI_MAX_RUNTIME_MINUTES ? `profile says ${minutes} min; the adapter caps every run at ${NUCLEI_MAX_RUNTIME_MINUTES} min` : `hard cap ${NUCLEI_MAX_RUNTIME_MINUTES} min` },
  ];
  for (const [k, v] of Object.entries(config)) {
    if (k in NUCLEI_LIMITS || ["mode", "template_set", "spec_source"].includes(k)) continue;
    rows.push({ label: k.replace(/_/g, " "), value: Array.isArray(v) ? v.join(", ") : String(v), note: "additional profile key (shown as stored)" });
  }
  return rows;
}

export const NUCLEI_DESCRIPTOR: ScannerDescriptor = {
  key: "nuclei", page: "api-security", title: "Nuclei allowlisted templates", shortName: "Nuclei", module: "api", scanner: "nuclei-api", profileKey: "api-passive",
  assetTypes: ["api"],
  tagline: `Nuclei ${NUCLEI_VERSION} runs a fixed, reviewed set of three low-impact HTTP templates (nuclei-templates ${NUCLEI_TEMPLATES_RELEASE}) against the approved API base URL, through the scanner egress proxy.`,
  behaviour: [
    "Starts the allowlisted nuclei binary with a fixed-shape command line: three vendored template files, the asset URL, rate and timeout from the profile, and the mandatory egress proxy.",
    "Each template sends one request (GET, GET, OPTIONS); no fuzzing, no payloads, no state changes.",
    "Reads JSONL matches, keeps only those on the asset's exact origin, de-duplicates and normalises them into findings.",
    "Findings are persisted by the standard finding-ingestion workflow and appear on the Vulnerabilities page.",
  ],
  restrictions: [
    `Enabled templates: ${NUCLEI_ENABLED_TEMPLATES.length} HTTP templates (${NUCLEI_ENABLED_TEMPLATES.map((t) => t.label).join(", ")}). Vendored but disabled: ${NUCLEI_DISABLED_TEMPLATES.length} TLS templates.`,
    "Template set is fixed (baseline-headers): no tags, template ids, paths, workflows, custom headers, variables or extra flags can be supplied.",
    "Proxy is mandatory and fail-closed: without the scanner egress proxy the run is refused; every request goes through it.",
    "Raw request/response output is omitted (-omit-raw); the parser never reads request or response bodies; evidence is the template id and matcher name only, redacted.",
    "No Interactsh / out-of-band callbacks; unsigned or modified templates are refused (-disable-unsigned-templates); template updates disabled.",
    "Off-origin matches are discarded; rate 1–5 requests/s; no retries; one template and one host at a time.",
    `Hard execution cap ${NUCLEI_MAX_RUNTIME_MINUTES} minutes regardless of the profile's duration.`,
    "Run facts (records parsed, target response observed) are recorded in the audit log, visible to administrators only.",
  ],
  warnings: [NUCLEI_ZERO_WARNING, NUCLEI_TLS_DISABLED_REASON, WORKER_TARGET_NOTE],
  resultsNote: "Nuclei matches become findings through the standard ingestion workflow. Findings are linked to the asset and the scanner, not to one job. A run with no findings is 'nothing observed', not 'secure': the target may not have answered through the proxy.",
  describeConfig: describeNucleiConfig,
  summaryKeys: [
    { key: "records_valid", label: "Matches parsed" }, { key: "target_response_observed", label: "Target response observed" }, { key: "dropped_out_of_scope", label: "Dropped: off-origin" },
    { key: "dropped_duplicate", label: "Dropped: duplicate" }, { key: "skipped_invalid", label: "Lines skipped (invalid)" }, { key: "results_truncated", label: "Output truncated" },
    { key: "template_set", label: "Template set" }, { key: "nuclei_version", label: "Nuclei version" }, { key: "templates_release", label: "Templates release" }, { key: "finding_count", label: "Findings reported" },
  ],
};

// --------------------------------------------------------------------------
// Offline OpenAPI checks (openapi-checks, module api, api) — Day 23
// --------------------------------------------------------------------------
export const OPENAPI_REQUIRES_SPEC =
  "Requires an imported OpenAPI specification on the asset (Assets page → OpenAPI specification). Without one the worker fails the job with 'adapter unavailable'.";
export const OPENAPI_OFFLINE_NOTE =
  "Offline: the checks read the stored, redacted document only. No request is sent to the API; findings describe the document, not the deployed service.";

export function describeOpenApiChecksConfig(config: Record<string, unknown>): ConfigRow[] {
  const minutes = typeof config.max_duration_minutes === "number" ? config.max_duration_minutes : 5;
  const rows: ConfigRow[] = [
    { label: "Checks", value: String(config.checks ?? "baseline"), note: "the only check set: plaintext servers, origin mismatch, missing/weak/disabled security declarations, deprecated operations, missing operationId/responses, redacted secrets" },
    { label: "Input", value: "Current imported specification", note: "read from the platform database; never fetched from a URL" },
    { label: "Network", value: "None", note: "no HTTP, DNS or TLS; nothing is contacted" },
    { label: "Maximum duration", value: `${minutes} min`, note: "worker deadline (allowed 5–60); a document is checked in seconds" },
  ];
  for (const [k, v] of Object.entries(config)) {
    if (["checks", "max_duration_minutes"].includes(k)) continue;
    rows.push({ label: k.replace(/_/g, " "), value: Array.isArray(v) ? v.join(", ") : String(v), note: "additional profile key (shown as stored)" });
  }
  return rows;
}

export const OPENAPI_DESCRIPTOR: ScannerDescriptor = {
  key: "openapi", page: "api-security", title: "OpenAPI specification checks (offline)", shortName: "OpenAPI checks", module: "api", scanner: "openapi-checks", profileKey: "api-openapi-checks",
  assetTypes: ["api"],
  tagline: "Declarative checks over the asset's imported OpenAPI document — no network access, no scanner process.",
  behaviour: [
    "Loads the asset's current imported specification (canonical, redacted copy) from the platform database.",
    "Evaluates declarative rules: http:// servers, servers on another origin, no security schemes, operations without or with explicitly disabled security, Basic / query-string API key / OAuth2 implicit schemes, deprecated operations, missing operationId or responses, values redacted at import.",
    "Emits findings through the standard ingestion workflow; each states a documentation fact, never that the deployed API is exploitable.",
  ],
  restrictions: [
    "No network access of any kind; the job cannot discover anything about the live API.",
    "Operates only on a specification imported and validated through the platform; external $refs were already refused at import.",
    "Single fixed check set; no options beyond the profile's duration.",
    "An imported endpoint is documentation: it is never passed to Nuclei or any other scanner and never expands authorization scope.",
  ],
  warnings: [OPENAPI_REQUIRES_SPEC, OPENAPI_OFFLINE_NOTE],
  resultsNote: "Findings are statements about the document (e.g. 'no authentication requirement declared for POST /x'), produced offline and linked to the asset and the scanner 'openapi-checks'. They do not prove the deployed API behaves the same way.",
  describeConfig: describeOpenApiChecksConfig,
  summaryKeys: [
    { key: "specification_version", label: "Specification version" }, { key: "finding_count", label: "Findings reported" }, { key: "rules_fired", label: "Rules fired" },
    { key: "offline", label: "Offline" }, { key: "network_access", label: "Network access" },
  ],
};

export const SCANNERS: readonly ScannerDescriptor[] = [ZAP_DESCRIPTOR, NUCLEI_DESCRIPTOR, OPENAPI_DESCRIPTOR];
export const descriptorForPage = (page: string): ScannerDescriptor => SCANNERS.find((d) => d.page === page) ?? ZAP_DESCRIPTOR;
/** Exact adapter match first (several descriptors share module "api"), module as fallback for unknown adapters. */
export const descriptorForJob = (job: Pick<ScanJob, "module" | "scanner">): ScannerDescriptor | null =>
  SCANNERS.find((d) => d.scanner === job.scanner) ?? SCANNERS.find((d) => d.module === job.module) ?? null;

// --------------------------------------------------------------------------
// Compatibility, submission and gating (pure)
// --------------------------------------------------------------------------
export const compatibleAssets = (d: ScannerDescriptor, assets: readonly Asset[]): Asset[] => assets.filter((a) => d.assetTypes.includes(a.asset_type));

/** Enabled profiles of the descriptor's module that the server says support the asset type, run by the descriptor's adapter. */
export const compatibleProfiles = (d: ScannerDescriptor, profiles: readonly ScanProfile[], type?: AssetType | null): ScanProfile[] =>
  profiles.filter((p) => p.module === d.module && p.scanner_adapter === d.scanner && p.is_enabled && (type == null || p.supported_asset_types.includes(type)));

/** History rows belong to the descriptor whose adapter ran them (module alone is ambiguous since Day 23). */
export const isDescriptorJob = (d: ScannerDescriptor, job: Pick<ScanJob, "module" | "scanner">): boolean => job.scanner === d.scanner;

/** The only body ever sent: no overrides, no scanner options. */
export const submissionBody = (asset: Pick<Asset, "id">, profile: Pick<ScanProfile, "id">): ScanJobCreate => ({ asset_id: asset.id, profile_id: profile.id });

/** Why the user cannot queue yet; empty means ready. Never a substitute for the server's checks. */
export function submissionBlockers(input: { projectId: string | null; asset: Asset | null; profile: ScanProfile | null; approved: boolean | null; acknowledged: boolean; canSubmit: boolean }): string[] {
  const out: string[] = [];
  if (!input.canSubmit) out.push("Your role cannot queue assessments (analyst or administrator required).");
  if (!input.projectId) out.push("Select a project.");
  if (!input.asset) out.push("Select a compatible asset.");
  if (!input.profile) out.push("Select a scan profile.");
  // Day 28: the server refuses these; say so before the request.
  if (input.profile && !input.profile.adapter_implemented) out.push("This profile's scanner is not available in this release, so it cannot be queued.");
  if (input.asset && input.profile && input.approved !== true) out.push("The backend has not approved this asset for the module.");
  if (!input.acknowledged) out.push("Acknowledge the scope and safety warnings.");
  return out;
}

/** Findings navigation: project + asset + scanner only. There is no scan_job_id filter on the backend. */
export const findingsFilter = (d: ScannerDescriptor, projectId: string, assetId: string): FindingListParams => ({ project_id: projectId, asset_id: assetId, scanner: d.scanner });

/** The audit route is admin-only (`require_admin`); mirror it so other roles are never asked. */
export const canViewRunSummary = (user: Pick<CurrentUser, "role"> | null): boolean => user?.role === "admin";

/** Heuristic pre-warning mirroring the adapters' private-host rules; the worker remains authoritative. */
export function privateTargetWarning(url: string): string | null {
  let host: string;
  try { host = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, ""); } catch { return null; }
  const suffixes = [".localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".corp", ".intranet"];
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  let flagged: boolean;
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    flagged = a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  } else if (host.includes(":")) {
    flagged = host === "::1" || host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80");
  } else {
    flagged = host === "localhost" || host === "localhost.localdomain" || suffixes.some((s) => host.endsWith(s)) || !host.includes(".");
  }
  return flagged ? `This target (${host}) looks private, loopback or internal. The worker will refuse it as an unsupported target unless the deployment explicitly allows private targets; the job can still be queued.` : null;
}

// --------------------------------------------------------------------------
// Execution summary from admin-only audit events
// --------------------------------------------------------------------------
export function runSummary(d: ScannerDescriptor, events: readonly AuditEvent[]): RunSummary | null {
  const ev = events.find((e) => e.event_type === "execution.completed")
    ?? events.find((e) => e.event_type === "execution.timed_out")
    ?? events.find((e) => e.event_type === "execution.failed");
  if (!ev) return null;
  const m = ev.metadata ?? {};
  const facts = d.summaryKeys.filter(({ key }) => m[key] !== undefined && m[key] !== null).map(({ key, label }) => {
    const v = m[key];
    return { label, value: typeof v === "boolean" ? (v ? "yes" : "no") : String(v) };
  });
  return {
    outcome: ev.event_type === "execution.completed" ? "completed" : ev.event_type === "execution.timed_out" ? "timed_out" : "failed",
    occurredAt: ev.occurred_at, detail: ev.detail, facts,
    targetResponseObserved: typeof m.target_response_observed === "boolean" ? m.target_response_observed : null,
  };
}
