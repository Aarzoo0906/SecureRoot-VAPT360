/**
 * Import a Greenbone / OpenVAS XML report for the selected network asset
 * (2026-11-26). The backend validates the file, requires the asset to be
 * approved for the network module, records the import as a completed scan
 * job and ingests the findings; nothing is executed and the file is not kept.
 */
import { FileUp } from "lucide-react";
import { useRef, useState } from "react";
import { ApiError } from "../../services/api";
import type { Asset } from "../../services/assets";
import { importGreenboneReport, type ImportResult } from "../../services/imports";
import { checkImportFile, importSummaryRows } from "../../utils/reportImport";
import { Button } from "../ui/Button";
import { Card, CardHeader } from "../ui/Card";

interface Props {
  projectId: string;
  asset: Asset;
  approved: boolean;
  onImported: (result: ImportResult) => void;
  onOpenJob: (jobId: string) => void;
}

export function GreenboneImportCard({ projectId, asset, approved, onImported, onOpenJob }: Props) {
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ImportResult | null>(null);
  const check = checkImportFile(file);
  const fileError = "message" in check ? check.message : null;

  const submit = async () => {
    if (!file || !check.ok || busy || !approved) return;
    setBusy(true);
    setError(null);
    try {
      const imported = await importGreenboneReport(projectId, asset.id, file);
      setResult(imported);
      setFile(null);
      if (input.current) input.current.value = "";
      onImported(imported);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The report could not be imported. Try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader title="Import a Greenbone report (optional)"
                  description={`Add results from a Greenbone / OpenVAS XML export for ${asset.name}. The asset must be approved for network assessment; the file is read once and not stored.`} />
      <div className="space-y-3 px-5 pb-5 text-xs">
        {!approved && (
          <p role="status" className="rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-warning-fg">
            This asset is not approved for network assessment, so a report cannot be imported for it.
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-text-muted" htmlFor="greenbone-file">Report file (.xml, up to 10 MB)</label>
          <input id="greenbone-file" ref={input} type="file" accept=".xml,application/xml,text/xml" disabled={!approved || busy}
                 onChange={(e) => { setFile(e.target.files?.[0] ?? null); setError(null); setResult(null); }}
                 className="text-text-main file:mr-2 file:rounded file:border-0 file:bg-surface-raised file:px-2 file:py-1 file:text-text-main" />
          <Button size="sm" variant="primary" onClick={submit} disabled={!approved || busy || !file || !check.ok}
                  icon={<FileUp className="h-3.5 w-3.5" aria-hidden="true" />}>
            {busy ? "Importing…" : "Import report"}
          </Button>
        </div>
        {file && fileError && <p role="alert" className="text-critical-fg">{fileError}</p>}
        {error && <p role="alert" className="text-critical-fg">{error}</p>}
        {result && (
          <div role="status" className="rounded-lg border border-success/30 bg-success/10 px-3 py-2 text-text-main">
            <p className="font-semibold">Report imported.</p>
            <dl className="mt-1 grid grid-cols-[10rem_1fr] gap-x-3">
              {importSummaryRows(result.summary).map((r) => (
                <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd>{r.value}</dd></div>
              ))}
            </dl>
            <Button size="sm" variant="ghost" className="mt-1" onClick={() => onOpenJob(result.scan_job.id)}>View the import job</Button>
          </div>
        )}
      </div>
    </Card>
  );
}
