/**
 * Import an OpenAPI document for an `api` asset: paste or load a file (read
 * in the browser, sent as JSON text — never multipart, never a filename),
 * validate on the server, review errors / warnings / servers / inventory /
 * security observations, acknowledge, import. The server re-validates on
 * import and stores a canonical, redacted copy as a new version. Nothing
 * here changes the asset, its scope or any scanner target.
 */
import { AlertTriangle, CheckCircle2, FileUp, ShieldAlert } from "lucide-react";
import { useRef, useState, type ChangeEvent } from "react";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import type { Asset } from "../../services/assets";
import { importSpecification, validateSpecification, type SpecFormat, type Specification, type ValidationResult } from "../../services/specifications";
import { runExclusive } from "../../utils/exclusive";
import { ACCEPTED_FILE_TYPES, clientPrecheck, comparisonLabel, detectFormat, groupIssues, observations, prettyPath, specErrorMessage, utf8Bytes } from "../../utils/specifications";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Input, Select, Textarea } from "../ui/FormField";
import { InventoryTable } from "./InventoryTable";

interface Props { asset: Asset; onClose: () => void; onImported: (spec: Specification) => void }

const TONE = { ok: "text-success-fg", warn: "text-warning-fg", dim: "text-text-dim", bad: "text-critical-fg" } as const;

export function SpecificationImportDrawer({ asset, onClose, onImported }: Props) {
  const toast = useToast();
  const [content, setContent] = useState("");
  const [format, setFormat] = useState<SpecFormat | "">("");
  const [label, setLabel] = useState("");
  const [fileName, setFileName] = useState<string | null>(null);   // display only; never sent
  const [result, setResult] = useState<ValidationResult | null>(null);
  const [validatedHash, setValidatedHash] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [issues, setIssues] = useState<Record<string, string>>({});
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState<"validate" | "import" | null>(null);
  const inFlight = useRef(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const reset = () => { setResult(null); setValidatedHash(null); setError(null); setIssues({}); setAcknowledged(false); };
  const precheck = clientPrecheck(content);
  const effectiveFormat: SpecFormat = format || detectFormat(content);
  // The review must refer to exactly the text that will be imported.
  const stale = result !== null && validatedHash !== `${effectiveFormat}:${content.length}:${utf8Bytes(content)}`;

  const onFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024 + 1024) { setError(`The file is ${(file.size / 1024 / 1024).toFixed(2)} MiB; the limit is 2 MiB.`); return; }
    const reader = new FileReader();
    reader.onload = () => { setContent(String(reader.result ?? "")); setFileName(file.name); setFormat(/\.ya?ml$/i.test(file.name) ? "yaml" : /\.json$/i.test(file.name) ? "json" : ""); reset(); };
    reader.onerror = () => setError("The file could not be read in the browser.");
    reader.readAsText(file);
  };

  const validate = () => {
    if (precheck || busy) return;
    void runExclusive(inFlight, async () => {
      setBusy("validate"); setError(null); setIssues({}); setAcknowledged(false);
      try {
        const r = await validateSpecification(asset.id, { content, format: format || undefined, label: label.trim() || undefined });
        setResult(r); setValidatedHash(`${effectiveFormat}:${content.length}:${utf8Bytes(content)}`);
      } catch (err) {
        const e = err instanceof ApiError ? err : null;
        setResult(null); setError(specErrorMessage(e, "validate")); setIssues(e?.fieldErrors ?? {});
      } finally { setBusy(null); }
    });
  };

  const doImport = () => {
    if (!result?.valid || stale || !acknowledged || busy) return;
    void runExclusive(inFlight, async () => {
      setBusy("import"); setError(null); setIssues({});
      try {
        const spec = await importSpecification(asset.id, { content, format: format || undefined, label: label.trim() || undefined, acknowledged: true });
        toast.success(`Specification version ${spec.version} imported for ${asset.name}.`, `SHA-256 ${spec.content_sha256.slice(0, 16)}… · ${spec.operation_count} operation(s)`);
        onImported(spec);
      } catch (err) {
        const e = err instanceof ApiError ? err : null;
        setError(specErrorMessage(e, "import")); setIssues(e?.fieldErrors ?? {});
        if (e?.status === 422) { setResult(null); setAcknowledged(false); }   // the server's view changed; validate again
      } finally { setBusy(null); }
    });
  };

  const obs = result ? observations(result) : null;

  return (
    <Drawer open onClose={onClose} size="lg" closeDisabled={busy !== null} title="Import OpenAPI specification"
            description={`${asset.name} · ${asset.target}. JSON or YAML, OpenAPI 3.0.x / 3.1.x, up to 2 MiB. Sent as text; the server validates and stores a redacted canonical copy.`}
            footer={
              <>
                <Button size="sm" variant="ghost" onClick={onClose} disabled={busy !== null}>Cancel</Button>
                <Button size="sm" variant="ghost" onClick={validate} disabled={busy !== null || !!precheck}>{busy === "validate" ? "Validating…" : result ? "Validate again" : "Validate"}</Button>
                <Button size="sm" variant="primary" onClick={doImport} disabled={busy !== null || !result?.valid || stale || !acknowledged}>{busy === "import" ? "Importing…" : "Import as new version"}</Button>
              </>
            }>
      <div className="space-y-4 text-sm">
        <section className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <FormField label="Format" hint="Detected from the content when left on Auto.">
              {(c) => <Select<SpecFormat> {...c} value={format} onChange={(v) => { setFormat(v); reset(); }} placeholder={`Auto (${detectFormat(content)})`} options={[{ value: "json", label: "JSON" }, { value: "yaml", label: "YAML" }]} disabled={busy !== null} />}
            </FormField>
            <FormField label="Label (optional)" hint="Shown in the version history; not a file name.">
              {(c) => <Input {...c} value={label} onChange={(e) => setLabel(e.target.value)} maxLength={100} disabled={busy !== null} placeholder="e.g. v2.3 from vendor" />}
            </FormField>
            <div className="pb-1">
              <input ref={fileRef} type="file" accept={ACCEPTED_FILE_TYPES} className="hidden" onChange={onFile} aria-label="Load specification file" />
              <Button size="sm" variant="ghost" onClick={() => fileRef.current?.click()} disabled={busy !== null} icon={<FileUp className="h-3.5 w-3.5" aria-hidden="true" />}>Load file…</Button>
              {fileName && <span className="ml-2 text-[11px] text-text-dim">{fileName} (read in your browser; the name is not uploaded)</span>}
            </div>
          </div>
          <FormField label="Specification document" required hint={`${utf8Bytes(content).toLocaleString()} bytes`} error={precheck && content ? precheck : undefined}>
            {(c) => <Textarea {...c} value={content} onChange={(e) => { setContent(e.target.value); setFileName(null); reset(); }} rows={10} spellCheck={false} disabled={busy !== null}
                              className="font-mono text-[11px]" placeholder={'{\n  "openapi": "3.0.3",\n  "info": { "title": "…", "version": "…" },\n  "paths": { … }\n}'} />}
          </FormField>
        </section>

        {error && (
          <div role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">
            <p className="flex items-start gap-2"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />{error}</p>
            {Object.keys(issues).length > 0 && <ul className="mt-2 space-y-0.5 pl-6">{Object.entries(issues).slice(0, 20).map(([p, m]) => <li key={p}><span className="font-mono text-text-dim">{prettyPath(p)}</span>: {m}</li>)}</ul>}
          </div>
        )}

        {result && (
          <section aria-labelledby="val-title" className="space-y-4 rounded-lg border border-border p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 id="val-title" className="flex items-center gap-2 text-xs font-semibold text-text-main">
                {result.valid ? <CheckCircle2 className="h-4 w-4 text-success-fg" aria-hidden="true" /> : <ShieldAlert className="h-4 w-4 text-critical-fg" aria-hidden="true" />}
                {result.valid ? (result.warnings.length ? "Valid with warnings" : "Valid") : "Invalid"} — OpenAPI {result.spec_version || "?"}{result.title ? ` · ${result.title}` : ""}
              </h3>
              <p className="text-text-dim">{result.path_count} path(s) · {result.operation_count} operation(s) · {result.servers.length} server(s) · {result.size_bytes.toLocaleString()} bytes · SHA-256 <span className="font-mono">{result.content_sha256.slice(0, 12)}…</span></p>
            </div>
            {stale && <p className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">The document changed since this validation. Validate again before importing.</p>}

            {result.errors.length > 0 && (
              <div>
                <h4 className="font-medium text-critical-fg">{result.errors.length} error(s) — the document cannot be imported until these are fixed</h4>
                {groupIssues(result.errors).map((g) => (
                  <ul key={g.area} className="mt-1 space-y-0.5">{g.items.slice(0, 30).map((i, n) => <li key={n}><span className="font-mono text-text-dim">{prettyPath(i.path)}</span>: <span className="text-text-main">{i.message}</span></li>)}</ul>
                ))}
              </div>
            )}
            {result.warnings.length > 0 && (
              <details>
                <summary className="cursor-pointer font-medium text-warning-fg">{result.warnings.length} warning(s)</summary>
                <ul className="mt-1 space-y-0.5">{result.warnings.slice(0, 30).map((i, n) => <li key={n}><span className="font-mono text-text-dim">{prettyPath(i.path)}</span>: {i.message}</li>)}</ul>
              </details>
            )}

            <div>
              <h4 className="font-medium text-text-main">Declared servers vs. this asset ({result.asset_target})</h4>
              {result.servers.length === 0 ? <p className="mt-1 text-text-dim">No servers declared: OpenAPI treats this as the relative server “/”, i.e. the asset's own URL.</p> : (
                <ul className="mt-1 divide-y divide-border rounded-lg border border-border">
                  {result.servers.map((s, i) => (
                    <li key={i} className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5">
                      <span className="break-all font-mono text-text-main">{s.url}</span>
                      <span className={TONE[comparisonLabel[s.comparison].tone]}>{comparisonLabel[s.comparison].label}</span>
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-1 text-[11px] text-text-dim">Informational only. A different origin is <em>not</em> added to the asset or the scope; approve it separately on the Authorizations page if it is in contract.</p>
            </div>

            {obs && (
              <div>
                <h4 className="font-medium text-text-main">Security-related observations (from the document, not from the live API)</h4>
                <ul className="mt-1 grid gap-1 sm:grid-cols-2">
                  <li className={obs.undeclared ? "text-warning-fg" : "text-text-dim"}>{obs.undeclared} operation(s) without any declared security</li>
                  <li className={obs.none ? "text-warning-fg" : "text-text-dim"}>{obs.none} operation(s) explicitly “security: []”</li>
                  <li className={obs.httpServers ? "text-warning-fg" : "text-text-dim"}>{obs.httpServers} plaintext http:// server(s)</li>
                  <li className={obs.mismatchedServers ? "text-warning-fg" : "text-text-dim"}>{obs.mismatchedServers} server(s) on another origin</li>
                  <li className={obs.redactions ? "text-warning-fg" : "text-text-dim"}>{obs.redactions} secret-like value(s) redacted before storage</li>
                </ul>
                <p className="mt-1 text-[11px] text-text-dim">Counts cover the first {result.inventory_preview.length} operations shown below. Secret detection is pattern-based and best effort.</p>
              </div>
            )}

            <div>
              <h4 className="font-medium text-text-main">Endpoint inventory {result.operation_count > result.inventory_preview.length ? `(first ${result.inventory_preview.length} of ${result.operation_count})` : `(${result.operation_count})`}</h4>
              <InventoryTable rows={result.inventory_preview} dense />
              <p className="mt-1 text-[11px] text-text-dim">Documentation only: a listed endpoint is not an approved target and is not passed to any scanner.</p>
            </div>

            {result.valid && (
              <label className="flex items-start gap-2 text-xs text-text-main">
                <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} disabled={busy !== null || stale} className="mt-0.5" />
                <span>I have reviewed the servers, inventory and warnings. Importing stores a redacted copy as a new version; it does not change the asset, its authorization scope or any scan target.</span>
              </label>
            )}
          </section>
        )}
      </div>
    </Drawer>
  );
}
