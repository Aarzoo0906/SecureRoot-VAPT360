/**
 * Step 2 — choose an Nmap profile. Only enabled profiles of the network
 * module whose server-reported `supported_asset_types` include the selected
 * asset's type are offered. Every property shown comes from the profile
 * record; the configuration rows are a translation of `NmapScanConfig`.
 */
import type { AssetType } from "../../services/assets";
import type { ScanProfile } from "../../services/scanProfiles";
import { assetTypeLabel } from "../../utils/assets";
import { describeNmapConfig } from "../../utils/network";
import { StatusBadge } from "../ui/StatusBadge";

interface Props {
  profiles: ScanProfile[];
  assetType: AssetType;
  selectedId: string | null;
  onSelect: (profile: ScanProfile) => void;
  disabled?: boolean;
}

export function NmapProfileSelector({ profiles, assetType, selectedId, onSelect, disabled = false }: Props) {
  if (profiles.length === 0) {
    return <p className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs text-warning-fg">No enabled network profile supports {assetTypeLabel[assetType].toLowerCase()} assets, as reported by the server.</p>;
  }
  return (
    <ul className="grid gap-3 md:grid-cols-2" aria-label="Nmap profiles">
      {profiles.map((p) => {
        const rows = describeNmapConfig(p.config);
        const selected = p.id === selectedId;
        return (
          <li key={p.id}>
            <button type="button" onClick={() => onSelect(p)} disabled={disabled} aria-pressed={selected}
                    className={`flex h-full w-full flex-col rounded-card border p-4 text-left transition-colors hover:border-primary/50 disabled:cursor-not-allowed ${selected ? "border-primary/60 bg-primary/5" : "border-border bg-surface-base/40"}`}>
              <div className="flex items-start justify-between gap-2">
                <span className="text-sm font-semibold text-text-main">{p.name}</span>
                <StatusBadge status={p.adapter_implemented ? "Integrated" : "Planned"} />
              </div>
              <p className="mt-1 text-[11px] text-text-dim"><span className="font-mono">{p.key}</span> · adapter <span className="font-mono">{p.scanner_adapter}</span></p>
              {p.description && <p className="mt-2 text-xs text-text-muted">{p.description}</p>}
              <dl className="mt-3 grid grid-cols-[8.5rem_1fr] gap-x-2 gap-y-0.5 text-[11px]">
                {rows.map((r) => <div key={r.label} className="contents"><dt className="text-text-dim">{r.label}</dt><dd className="text-text-main">{r.value}</dd></div>)}
              </dl>
              <p className="mt-2 text-[11px] text-text-dim">Asset types (server): {p.supported_asset_types.map((t) => assetTypeLabel[t as AssetType] ?? `${t} (not registrable via the API)`).join(", ")}</p>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
