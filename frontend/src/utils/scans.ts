/**
 * Pure helpers for scan profiles and jobs: labels, terminal-state detection,
 * durations, profile ↔ asset matching (from the backend's own
 * `supported_asset_types`), status-badge mapping and error mapping.
 * No compatibility rule is invented here: a profile is eligible for an asset
 * exactly when the server listed that asset type for it.
 */
import type { Asset, AssetType, ScanModule } from "../services/assets";
import type { JobOutcome, ScanJob, ScanJobStatus } from "../services/scanJobs";
import type { ScanProfile } from "../services/scanProfiles";
import type { ScanStatus } from "../types";
import { can } from "./permissions.ts";

export const moduleLabel: Record<ScanModule, string> = {
  web: "Web Security", api: "API Security", mobile: "Mobile Security", network: "Network Security",
  // Retired modules: display-only fallback for historical jobs and profiles; never selectable
  // (selectable lists use ACTIVE_SCAN_MODULES).
  public_cloud: "Public cloud (retired)", private_cloud: "Private cloud (retired)",
  // Phase 2 completion: evidence-only jobs carrying promoted SBOM findings (never selectable, never queued).
  sbom: "SBOM analysis (evidence)",
  // Phase 3: container image scanning (optional module "container-scanning").
  container: "Container Security",
};

export const jobStatusLabel: Record<ScanJobStatus, ScanStatus> = {
  queued: "Queued", running: "Running", completed: "Completed", failed: "Failed", cancelled: "Cancelled",
};

export const jobStatusHint: Record<ScanJobStatus, string> = {
  queued: "Waiting for a worker. The worker re-checks the authorization before it starts.",
  running: "A worker holds the lease and the scanner is executing.",
  completed: "Finished; findings (if any) were ingested.",
  failed: "Stopped with an error; see the failure reason.",
  cancelled: "Cancelled by a user (before it started, or while running).",
};

export const TERMINAL_STATUSES: readonly ScanJobStatus[] = ["completed", "failed", "cancelled"];
export const isTerminal = (status: ScanJobStatus): boolean => TERMINAL_STATUSES.includes(status);
/** Only queued jobs can be cancelled, and only by the requester or an admin (server-enforced). */
/** Queued jobs are cancelled at once; running jobs get a cancellation request
 * the worker honours (final sprint Day 1). Not twice, never when finished. */
export const canCancel = (job: ScanJob, user: { id: string; role: string } | null): boolean =>
  (job.status === "queued" || (job.status === "running" && !job.cancel_requested_at)) &&
  user !== null && can(user.role, "runScans") && (user.role === "admin" || job.requested_by_id === user.id);

/** Plain-language outcome. A zero-finding success and a failure never read alike. */
export const outcomeLabel: Record<JobOutcome, string> = {
  succeeded: "Succeeded", partial: "Partial result", timed_out: "Timed out", interrupted: "Interrupted (worker shutdown)",
  cancelled: "Cancelled", target_unreachable: "Target unreachable", scope_rejected: "Rejected by scope or authorization",
  execution_failed: "Scanner failed", adapter_unavailable: "Scanner unavailable", invalid_configuration: "Invalid configuration",
  unsupported_target: "Unsupported target", parsing_failed: "Output could not be parsed", invalid_output: "Invalid scanner output",
  unsupported_version: "Unsupported scanner version", lease_expired: "Worker lost (lease expired)",
  worker_restarted: "Worker restarted", worker_error: "Worker error", ingestion_failed: "Findings could not be stored",
};

export function outcomeText(job: Pick<ScanJob, "status" | "outcome" | "cancel_requested_at">): string | null {
  if (job.status === "running" && job.cancel_requested_at) return "Cancellation requested; the worker is stopping the scanner";
  if (!job.outcome) return null;
  const label = outcomeLabel[job.outcome] ?? job.outcome;
  return job.outcome === "partial" ? `${label}: some output was cut at a size or count limit, so absence of a finding is not proof` : label;
}

/** Human duration between two ISO instants; null when either is missing/invalid. */
export function durationBetween(start: string | null, end: string | null): string | null {
  if (!start || !end) return null;
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return null;
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60), rs = s % 60;
  if (m < 60) return rs ? `${m}m ${rs}s` : `${m}m`;
  const h = Math.floor(m / 60), rm = m % 60;
  return rm ? `${h}h ${rm}m` : `${h}h`;
}

/** Run time: started→finished, or started→now while running (caller passes `now`). */
export const jobDuration = (job: ScanJob, now: Date = new Date()): string | null =>
  job.status === "running" ? durationBetween(job.started_at, now.toISOString()) : durationBetween(job.started_at, job.finished_at);

/** Profiles the server says support this asset's type (and are enabled). */
export const profilesForAsset = (profiles: readonly ScanProfile[], asset: Asset | null): ScanProfile[] =>
  asset ? profiles.filter((p) => p.is_enabled && p.adapter_implemented && p.supported_asset_types.includes(asset.asset_type)) : [];

/** Assets whose type the profile supports. */
export const assetsForProfile = (assets: readonly Asset[], profile: ScanProfile | null): Asset[] =>
  profile ? assets.filter((a) => profile.supported_asset_types.includes(a.asset_type)) : [...assets];

export const supportsAssetType = (profile: ScanProfile, type: AssetType): boolean => profile.supported_asset_types.includes(type);

/** Short, honest summary of a profile's config for cards (keys the backend exposes). */
export function configSummary(config: ScanProfile["config"]): string[] {
  return Object.entries(config)
    .filter(([k]) => k !== "max_duration_minutes")
    .map(([k, v]) => `${k.replace(/_/g, " ")}: ${Array.isArray(v) ? (v.length ? v.join(", ") : "none") : String(v)}`)
    .concat(typeof config.max_duration_minutes === "number" ? [`max duration: ${config.max_duration_minutes} min`] : []);
}

/** Parse the backend's "Scan not authorized (<reason>): <detail>" 409 text. */
export function parseNotAuthorized(detail: string | null): { reason: string; detail: string } | null {
  const m = /^Scan not authorized \(([a-z_]+)\): (.*)$/s.exec(detail ?? "");
  return m ? { reason: m[1], detail: m[2] } : null;
}

export function scanJobErrorMessage(status: number | null, detail: string | null, action: "create" | "cancel" | "load"): string {
  switch (status) {
    case 400: return "The request was not valid. Review the selection and try again.";
    case 401: return "Your session has expired. Please sign in again.";
    case 403: return action === "cancel" ? "Only the user who queued this job or an administrator can cancel it." : "You do not have permission to queue scan jobs.";
    case 404: return action === "create" ? "The asset or scan profile no longer exists." : "This scan job no longer exists.";
    case 409: {
      const na = parseNotAuthorized(detail);
      if (na) return `The backend refused the scan — not authorized (${na.reason.replace(/_/g, " ")}): ${na.detail}`;
      if (/disabled/i.test(detail ?? "")) return "This scan profile is disabled.";
      if (/Only queued jobs/i.test(detail ?? "")) return "Only queued jobs can be cancelled; this job has already started or finished.";
      return detail ?? "The request conflicts with the current state.";
    }
    case 422: return detail ?? "The selection is not valid for this profile.";
    case 503: return "The job was recorded but could not be queued; it has been marked failed. Try again later.";
    case null: return "Could not reach the server. Check your connection and try again.";
    default: return status >= 500 ? "The server could not complete the request. Please try again later." : (detail ?? `Request failed (${status}).`);
  }
}
