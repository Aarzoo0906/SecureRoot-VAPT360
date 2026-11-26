/**
 * Greenbone XML import checks before upload (2026-11-26). The server is the
 * authority (size cap, XML parsing, asset approval); these checks only spare
 * the user an obviously doomed upload. Pure, so it runs under `node --test`.
 */
export const MAX_IMPORT_BYTES = 10 * 1024 * 1024;

export type ImportFileCheck = { ok: true } | { ok: false; message: string };

export function checkImportFile(file: { name: string; size: number } | null): ImportFileCheck {
  if (!file) return { ok: false, message: "Choose a Greenbone XML report." };
  if (!/\.xml$/i.test(file.name)) return { ok: false, message: "Choose an .xml file exported from Greenbone / OpenVAS." };
  if (file.size === 0) return { ok: false, message: "The file is empty." };
  if (file.size > MAX_IMPORT_BYTES) return { ok: false, message: "The file is larger than 10 MB, the import limit." };
  return { ok: true };
}

/** Readable lines for the import summary returned by the server. */
export function importSummaryRows(summary: Record<string, unknown>): { label: string; value: string }[] {
  const labels: Record<string, string> = {
    findings_reported: "Results in the report",
    created_count: "New findings",
    updated_count: "Updated findings",
    reopened_count: "Reopened findings",
    duplicate_count: "Duplicates",
    skipped_count: "Skipped",
    failed_count: "Failed",
  };
  return Object.entries(labels)
    .filter(([key]) => summary[key] !== undefined && summary[key] !== null)
    .map(([key, label]) => ({ label, value: String(summary[key]) }));
}
