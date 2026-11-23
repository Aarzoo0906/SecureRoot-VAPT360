/**
 * Pure helpers for the Mobile Security page (Day 2): client-side APK checks
 * that mirror the server's first checks (the server re-validates everything,
 * including the zip structure and zip-bomb ratios), execution-summary rows
 * and small formatters. No React, no DOM.
 */
import type { Asset } from "../services/assets.ts";
import type { ScanJob } from "../services/scanJobs.ts";

export const MOBSF_SCANNER = "mobsf-static";
/** Must match MOBILE_UPLOAD_MAX_BYTES on the server (default 100 MiB). */
export const MAX_APK_BYTES = 100 * 1024 * 1024;
/** ZIP local-file header: every APK starts with it. */
export const ZIP_SIGNATURE = [0x50, 0x4b, 0x03, 0x04] as const;

const NAME = /^[A-Za-z0-9][A-Za-z0-9._ -]{0,195}\.apk$/i;

/** Why the chosen file cannot be uploaded, or null. `head` = the first bytes, when read. */
export function apkFileProblem(file: { name: string; size: number }, head?: Uint8Array | null): string | null {
  const name = file.name.trim();
  if (/\.ipa$/i.test(name)) return "iOS IPA files are not supported in this release. Upload an Android APK.";
  if (!/\.apk$/i.test(name)) return "Choose an Android package (.apk) file.";
  if (!NAME.test(name)) return "Rename the file: letters, digits, '.', '_', '-' and spaces only, ending in .apk.";
  if (file.size === 0) return "The file is empty.";
  if (file.size > MAX_APK_BYTES) return `The file is ${formatBytes(file.size)}; the limit is ${formatBytes(MAX_APK_BYTES)}.`;
  if (head && (head.length < 4 || ZIP_SIGNATURE.some((b, i) => head[i] !== b))) return "This file is not an APK (it does not start with the ZIP signature).";
  return null;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

/** Android mobile_application assets (iOS assets cannot be analysed in this release). */
export function androidAssets(assets: readonly Asset[]): Asset[] {
  return assets.filter((a) => a.asset_type === "mobile_application"
    && String((a.attributes as Record<string, unknown> | null | undefined)?.platform ?? "android").toLowerCase() === "android");
}

export const isMobsfJob = (job: Pick<ScanJob, "scanner" | "module">): boolean => job.scanner === MOBSF_SCANNER || job.module === "mobile";

export interface SummaryRow { label: string; value: string }

/** Rows for the admin-only execution summary (`execution.completed` metadata). */
export function mobileExecutionSummary(meta: Record<string, unknown>): SummaryRow[] {
  const s = (k: string) => (meta[k] === undefined || meta[k] === null || meta[k] === "" ? null : String(meta[k]));
  const rows: SummaryRow[] = [];
  const push = (label: string, value: string | null) => { if (value !== null) rows.push({ label, value }); };
  push("App", [s("app_name"), s("package_name")].filter(Boolean).join(" · ") || null);
  push("Version", s("version_name"));
  push("SDK", s("min_sdk") || s("target_sdk") ? `min ${s("min_sdk") ?? "?"} · target ${s("target_sdk") ?? "?"}` : null);
  const score = typeof meta.security_score === "number" ? meta.security_score : null;
  push("MobSF security score", score !== null && score >= 0 ? `${score} / 100` : null);
  if (typeof meta.permissions_total === "number") {
    push("Permissions", `${meta.permissions_total} requested · ${meta.permissions_dangerous ?? 0} dangerous · ${meta.permissions_signature ?? 0} signature`);
  }
  push("Findings", s("finding_count"));
  push("Analyzer", s("mobsf_version") ? `MobSF ${s("mobsf_version")} (static only)` : null);
  push("Completeness", meta.analysis_incomplete ? `INCOMPLETE: ${s("failed_steps") ?? "a step failed"}. Results are partial.` : (meta.status === "succeeded" ? "All analysis steps completed" : null));
  push("MobSF scan deleted after analysis", meta.mobsf_scan_deleted === undefined ? null : meta.mobsf_scan_deleted ? "Yes" : "No (check the MobSF service)");
  return rows;
}

/** Dangerous-permission findings carry the permission in the title. */
export const permissionFromTitle = (title: string): string | null => {
  const m = /^Dangerous Android permission requested: (.+)$/.exec(title);
  return m ? m[1] : null;
};
