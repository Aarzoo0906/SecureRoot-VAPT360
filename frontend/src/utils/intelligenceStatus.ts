/**
 * Vulnerability intelligence sources (2026-12-10): turns GET /sbom/vulnerability-intelligence/status into display rows.
 * Facts only: a missing value stays null and is shown as "—"/"Never"; nothing is estimated. Older servers without the
 * KEV/EPSS fields produce rows marked `unavailable`.
 */
import type { ImportRunSummary, IntelligenceStatus } from "../services/sbomVulnerabilities.ts";

export type IntelligenceSourceKey = "osv" | "nvd" | "kev" | "epss";

export interface IntelligenceRow {
  key: IntelligenceSourceKey;
  label: string;
  /** What the count means for this source. */
  countLabel: string;
  count: number | null;
  /** The source's own date or version, when it states one. */
  sourceDate: string | null;
  lastImportAt: string | null;
  latestRun: ImportRunSummary | null;
  /** The latest run did not complete (failed, or still running). */
  latestRunProblem: "failed" | "running" | null;
  unavailable: boolean;
}

const LABELS: Record<IntelligenceSourceKey, string> = {
  osv: "OSV advisories", nvd: "NVD CVE records", kev: "CISA KEV (known exploited)", epss: "FIRST EPSS scores",
};

function runProblem(run: ImportRunSummary | undefined): IntelligenceRow["latestRunProblem"] {
  if (!run) return null;
  if (run.status === "failed") return "failed";
  if (run.status === "running") return "running";
  return null;
}

export function intelligenceRows(status: IntelligenceStatus): IntelligenceRow[] {
  const runs = status.latest_runs ?? {};
  const row = (key: IntelligenceSourceKey, countLabel: string, count: number | null, sourceDate: string | null,
               lastImportAt: string | null, unavailable = false): IntelligenceRow => ({
    key, label: LABELS[key], countLabel, count, sourceDate, lastImportAt, latestRun: runs[key] ?? null,
    latestRunProblem: runProblem(runs[key]), unavailable,
  });
  const kev = status.kev;
  const epss = status.epss;
  return [
    row("osv", "active", status.osv.active, null, status.osv.last_import_at),
    row("nvd", "active", status.nvd.active, null, status.nvd.last_import_at),
    kev ? row("kev", "listed", kev.active,
              kev.catalog_version ? `catalogue ${kev.catalog_version}` : kev.latest_date_added ? `latest entry ${kev.latest_date_added}` : null,
              kev.last_import_at)
        : row("kev", "listed", null, null, null, true),
    epss ? row("epss", "scored CVEs", epss.scores,
               epss.score_date ? `scores of ${epss.score_date}${epss.model_version ? ` (${epss.model_version})` : ""}` : null,
               epss.last_import_at)
         : row("epss", "scored CVEs", null, null, null, true),
  ];
}

/** True when no source holds any record (the analysis cannot run without OSV or NVD records). */
export function intelligenceEmpty(status: IntelligenceStatus): boolean {
  return status.osv.active + status.nvd.active === 0 && (status.kev?.active ?? 0) === 0 && (status.epss?.scores ?? 0) === 0;
}
