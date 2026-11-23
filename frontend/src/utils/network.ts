/**
 * Pure helpers for the Network Security Assessment page (Day 21).
 *
 * Everything here mirrors what the backend actually does and nothing more:
 *   * asset types — `NmapAdapter.capabilities.asset_types` ∩ `REGISTRABLE_ASSET_TYPES`
 *     (`host` exists on the adapter but cannot be registered through the API);
 *   * configuration meaning — `NmapScanConfig` / `build_arguments` in
 *     backend/app/scanners/network/nmap.py (closed schema; the argv is built
 *     server-side and nothing here is ever sent to the server);
 *   * range cap — `check_target`: IPv4 prefix ≥ /24, IPv6 ≥ /120, enforced by
 *     the worker, not at queue time;
 *   * execution summary — the five counters the worker writes into the
 *     `execution.completed` audit event (`NetworkInventory.summary()`).
 */
import type { Asset, AssetType } from "../services/assets";
import type { AuditEvent } from "../services/auditEvents";
import type { ScanJob } from "../services/scanJobs";
import type { ScanProfile } from "../services/scanProfiles";

export const NMAP_SCANNER = "nmap-discovery";
export const NETWORK_MODULE = "network";

/** Registrable asset types the Nmap adapter accepts. `host` is deliberately absent. */
export const NETWORK_ASSET_TYPES: readonly AssetType[] = ["domain", "ip_address", "network_range"];
export const isNetworkAsset = (asset: Pick<Asset, "asset_type">): boolean => NETWORK_ASSET_TYPES.includes(asset.asset_type);
export const networkAssets = (assets: readonly Asset[]): Asset[] => assets.filter(isNetworkAsset);

/** Enabled profiles of the network module whose server-reported asset types include `type` (when given). */
export const nmapProfiles = (profiles: readonly ScanProfile[], type?: AssetType | null): ScanProfile[] =>
  profiles.filter((p) => p.module === NETWORK_MODULE && p.is_enabled && (type == null || p.supported_asset_types.includes(type)));

export const isNmapJob = (job: Pick<ScanJob, "module" | "scanner">): boolean => job.module === NETWORK_MODULE || job.scanner === NMAP_SCANNER;

// --------------------------------------------------------------------------
// Network-range size (the backend's /24 and /120 caps, checked at the worker)
// --------------------------------------------------------------------------
export const MAX_IPV4_PREFIX = 24;
export const MAX_IPV6_PREFIX = 120;

export interface RangeCheck {
  version: 4 | 6 | null;
  prefix: number | null;
  /** Number of addresses, when it fits in a safe integer. */
  addresses: number | null;
  /** The worker would refuse this range (`unsupported_target`). */
  tooLarge: boolean;
}

/** Inspect a CIDR target as stored on a `network_range` asset. Never a security decision. */
export function checkRange(target: string): RangeCheck {
  const [addr, prefixText] = target.trim().split("/");
  const prefix = /^\d{1,3}$/.test(prefixText ?? "") ? Number(prefixText) : null;
  const version: 4 | 6 | null = addr.includes(":") ? 6 : /^\d{1,3}(\.\d{1,3}){3}$/.test(addr) ? 4 : null;
  if (version === null || prefix === null) return { version, prefix, addresses: null, tooLarge: false };
  const bits = (version === 4 ? 32 : 128) - prefix;
  const addresses = bits <= 52 ? 2 ** bits : null;
  const tooLarge = prefix < (version === 4 ? MAX_IPV4_PREFIX : MAX_IPV6_PREFIX);
  return { version, prefix, addresses, tooLarge };
}

/** Pre-warning for an oversized range; the backend remains authoritative. */
export function rangeWarning(asset: Pick<Asset, "asset_type" | "target">): string | null {
  if (asset.asset_type !== "network_range") return null;
  const r = checkRange(asset.target);
  if (!r.tooLarge) return null;
  const cap = r.version === 6 ? `/${MAX_IPV6_PREFIX}` : `/${MAX_IPV4_PREFIX}`;
  return `This range (/${r.prefix}) is larger than the ${cap} maximum the Nmap adapter accepts. The job can be queued, but the worker will refuse it as an unsupported target before anything is scanned.`;
}

/** Shown whenever a network_range assessment is being configured. Verbatim product wording. */
export const RANGE_SCOPE_WARNING =
  "Network-range authorization is currently evaluated at the asset level. Individual excluded IP assets inside an approved network range may not be excluded by the current Nmap execution configuration. Confirm the authorized range and exclusions before proceeding.";

// --------------------------------------------------------------------------
// Nmap configuration presentation (read-only; mirrors NmapScanConfig)
// --------------------------------------------------------------------------
export interface NmapConfigRow { label: string; value: string; note: string }

/** Rate caps are fixed server-side per timing (RATE_LIMITS in nmap.py). */
const TIMING: Record<string, { value: string; note: string }> = {
  polite: { value: "Polite", note: "nmap -T2, at most 50 packets per second (fixed by the platform)" },
  normal: { value: "Normal", note: "nmap -T3, at most 200 packets per second (fixed by the platform)" },
};

/** Human rows for an Nmap profile/job config. Unknown keys are shown verbatim, never interpreted. */
export function describeNmapConfig(config: Record<string, unknown>): NmapConfigRow[] {
  const rows: NmapConfigRow[] = [];
  const portSet = String(config.port_set ?? "top-100");
  if (portSet === "custom") rows.push({ label: "Ports", value: String(config.ports ?? "—"), note: "explicit list, at most 1024 ports (nmap -p)" });
  else rows.push({ label: "Ports", value: portSet === "top-1000" ? "Top 1000 TCP ports" : "Top 100 TCP ports", note: `nmap --top-ports ${portSet.split("-")[1] ?? "100"}` });
  const timing = TIMING[String(config.timing ?? "polite")] ?? { value: String(config.timing), note: "" };
  rows.push({ label: "Timing", value: timing.value, note: timing.note });
  const discovery = config.host_discovery !== false;
  rows.push({ label: "Host discovery", value: discovery ? "On" : "Off", note: discovery ? "hosts that do not answer discovery probes are skipped" : "every address is treated as up (nmap -Pn)" });
  const sv = config.service_detection === true;
  rows.push({ label: "Service detection", value: sv ? "On (light)" : "Off", note: sv ? "nmap -sV --version-intensity 2" : "port-table service names only" });
  const minutes = typeof config.max_duration_minutes === "number" ? config.max_duration_minutes : 60;
  rows.push({ label: "Maximum duration", value: `${minutes} min`, note: `nmap --host-timeout ${minutes * 60}s; the worker terminates the process after this` });
  for (const [k, v] of Object.entries(config)) {
    if (["port_set", "ports", "timing", "host_discovery", "service_detection", "max_duration_minutes"].includes(k)) continue;
    rows.push({ label: k.replace(/_/g, " "), value: Array.isArray(v) ? v.join(", ") : String(v), note: "additional profile key (shown as stored)" });
  }
  return rows;
}

/** What the platform fixes for every Nmap run (from the adapter's policy; not user-controllable). */
export const NMAP_FIXED_RESTRICTIONS: readonly string[] = [
  "TCP connect scan only (-sT); no SYN, UDP, FIN/Xmas/idle scans, OS detection, decoys, spoofing or fragmentation.",
  "No NSE scripts (--script is never used).",
  "No unrestricted all-ports mode (-p-); at most 1024 explicit ports or the top 100/1000.",
  "Timing limited to polite (-T2) or normal (-T3) with a fixed packet-rate cap.",
  "Network ranges at most /24 (IPv4) or /120 (IPv6).",
  "Target comes only from the registered asset; no additional arguments can be supplied.",
  "The executable is allowlisted and started without a shell, with bounded output and a hard timeout.",
];

// --------------------------------------------------------------------------
// Execution summary (admin-only audit events)
// --------------------------------------------------------------------------
export interface ExecutionSummary {
  outcome: "completed" | "failed" | "timed_out";
  occurredAt: string;
  detail: string;
  counters: { hosts_total: number; hosts_up: number; hosts_down: number; open_ports: number; services_identified: number } | null;
  scannerVersion: string | null;
  durationSeconds: number | null;
  findingCount: number | null;
}

const COUNTERS = ["hosts_total", "hosts_up", "hosts_down", "open_ports", "services_identified"] as const;

/** Extract the Nmap run summary from a job's audit events; null when no execution event exists. */
export function executionSummary(events: readonly AuditEvent[]): ExecutionSummary | null {
  const ev = events.find((e) => e.event_type === "execution.completed")
    ?? events.find((e) => e.event_type === "execution.timed_out")
    ?? events.find((e) => e.event_type === "execution.failed");
  if (!ev) return null;
  const m = ev.metadata ?? {};
  const hasCounters = COUNTERS.every((k) => typeof m[k] === "number");
  const num = (k: string): number | null => (typeof m[k] === "number" ? (m[k] as number) : null);
  return {
    outcome: ev.event_type === "execution.completed" ? "completed" : ev.event_type === "execution.timed_out" ? "timed_out" : "failed",
    occurredAt: ev.occurred_at,
    detail: ev.detail,
    counters: hasCounters ? Object.fromEntries(COUNTERS.map((k) => [k, m[k] as number])) as ExecutionSummary["counters"] : null,
    scannerVersion: typeof m.scanner_version === "string" ? m.scanner_version : null,
    durationSeconds: num("duration_seconds"),
    findingCount: num("finding_count"),
  };
}

/** Wording the results section must carry (product decision, Day 21). */
export const INVENTORY_LIMITATION =
  "Detailed host and port inventory is not currently retained by the platform. Available results are limited to persisted vulnerability findings and execution summary information where accessible.";
