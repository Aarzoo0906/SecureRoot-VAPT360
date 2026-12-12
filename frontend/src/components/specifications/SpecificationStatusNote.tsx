/**
 * Day 22 ↔ Day 23 bridge shown on the API assessment page once an asset is
 * selected: whether a specification is imported, and the fixed truths about
 * what that does and does not change for Nuclei and the offline checks.
 */
import { FileJson, Info } from "lucide-react";
import { useResource } from "../../hooks/useResource";
import type { Asset } from "../../services/assets";
import { listSpecifications } from "../../services/specifications";
import { formatDateTime } from "../../utils/findings";
import { NUCLEI_SPEC_NOTE } from "../../utils/specifications";
import { Button } from "../ui/Button";

interface Props { asset: Asset; scannerKey: string; onOpenAsset: (assetId: string) => void }

export function SpecificationStatusNote({ asset, scannerKey, onOpenAsset }: Props) {
  const specs = useResource(`specs-note:${asset.id}`, (signal) => listSpecifications(asset.id, false, signal), { keepPreviousOnReload: true });
  const current = (specs.data ?? []).find((s) => s.is_current) ?? null;
  return (
    <section aria-labelledby="spec-note-title" className="rounded-lg border border-border p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 id="spec-note-title" className="flex items-center gap-1.5 font-medium text-text-main"><FileJson className="h-3.5 w-3.5 text-text-dim" aria-hidden="true" />API specification</h4>
        <Button size="sm" variant="ghost" onClick={() => onOpenAsset(asset.id)}>Manage on the Assets page</Button>
      </div>
      <p className="mt-1 text-text-muted">
        {specs.state.kind === "loading" ? "Checking for an imported specification…"
          : specs.state.kind === "error" ? `Specification status unavailable: ${specs.state.message}`
          : current ? <>Version {current.version} imported {formatDateTime(current.created_at)} · {current.operation_count} operation(s) · {current.validation_summary.servers_mismatching} server(s) on another origin · SHA-256 <span className="font-mono">{current.content_sha256.slice(0, 12)}…</span></>
          : "No specification imported for this asset."}
      </p>
      {scannerKey === "openapi" && !current && specs.state.kind === "ready" && (
        <p role="alert" className="mt-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">The offline checks need an imported specification; a job queued now will fail at the worker with "adapter unavailable". Import one on the Assets page first.</p>
      )}
      <ul className="mt-2 space-y-0.5 text-[11px] text-text-dim">
        {NUCLEI_SPEC_NOTE.map((line) => <li key={line} className="flex items-start gap-1.5"><Info className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />{line}</li>)}
      </ul>
    </section>
  );
}
