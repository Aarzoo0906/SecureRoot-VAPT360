/**
 * What the selected scanner does, what the platform fixes, the effective
 * configuration of the chosen profile, and (Nuclei) the template inventory.
 * Pure presentation of the descriptor; nothing here is editable.
 */
import { AlertTriangle } from "lucide-react";
import type { ScanProfile } from "../../services/scanProfiles";
import { NUCLEI_DISABLED_TEMPLATES, NUCLEI_ENABLED_TEMPLATES, NUCLEI_TEMPLATES_RELEASE, NUCLEI_TLS_DISABLED_REASON, NUCLEI_VERSION, type ScannerDescriptor } from "../../utils/assessment";

interface Props { scanner: ScannerDescriptor; profile: ScanProfile | null; warnings: readonly string[] }

export function ScannerCapabilityPanel({ scanner, profile, warnings }: Props) {
  return (
    <div className="space-y-4 text-xs">
      <div className="grid gap-4 md:grid-cols-2">
        <section aria-labelledby="cap-behaviour">
          <h4 id="cap-behaviour" className="font-medium text-text-main">What a run does</h4>
          <ol className="mt-1 list-decimal space-y-0.5 pl-4 text-[11px] text-text-muted">{scanner.behaviour.map((b) => <li key={b}>{b}</li>)}</ol>
        </section>
        <section aria-labelledby="cap-fixed">
          <h4 id="cap-fixed" className="font-medium text-text-main">Fixed by the platform</h4>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-text-dim">{scanner.restrictions.map((r) => <li key={r}>{r}</li>)}</ul>
        </section>
      </div>

      {scanner.key === "nuclei" && (
        <section aria-labelledby="cap-templates" className="rounded-lg border border-border p-3">
          <h4 id="cap-templates" className="font-medium text-text-main">Template inventory — Nuclei {NUCLEI_VERSION}, nuclei-templates {NUCLEI_TEMPLATES_RELEASE}</h4>
          <div className="mt-2 grid gap-3 md:grid-cols-2">
            <div>
              <p className="text-[11px] font-medium text-success-fg">Enabled HTTP templates: {NUCLEI_ENABLED_TEMPLATES.length}</p>
              <ul className="mt-1 space-y-0.5 text-[11px] text-text-muted">{NUCLEI_ENABLED_TEMPLATES.map((t) => <li key={t.file}>{t.label} <span className="font-mono text-text-dim">{t.file}</span> — {t.requests}</li>)}</ul>
            </div>
            <div>
              <p className="text-[11px] font-medium text-warning-fg">Vendored but disabled TLS templates: {NUCLEI_DISABLED_TEMPLATES.length}</p>
              <ul className="mt-1 space-y-0.5 text-[11px] text-text-dim">{NUCLEI_DISABLED_TEMPLATES.map((t) => <li key={t.file}>{t.label} <span className="font-mono">{t.file}</span></li>)}</ul>
              <p className="mt-1 text-[11px] text-text-dim">{NUCLEI_TLS_DISABLED_REASON}</p>
            </div>
          </div>
        </section>
      )}

      {profile && (
        <section aria-labelledby="cap-config">
          <h4 id="cap-config" className="font-medium text-text-main">Effective configuration — {profile.name} <span className="font-mono text-text-dim">{profile.key}</span></h4>
          <dl className="mt-1 grid grid-cols-[9rem_1fr] gap-x-3 gap-y-1.5" aria-label="Scan configuration">
            {scanner.describeConfig(profile.config).map((r) => <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd className="text-text-main">{r.value}<span className="block text-[11px] text-text-dim">{r.note}</span></dd></div>)}
          </dl>
          <p className="mt-1 text-[11px] text-text-dim">Values come from the platform-defined profile; this page sends no overrides.</p>
        </section>
      )}

      {warnings.length > 0 && (
        <ul className="space-y-2" aria-label="Warnings">
          {warnings.map((w) => <li key={w} className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-fg"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />{w}</li>)}
        </ul>
      )}
    </div>
  );
}
