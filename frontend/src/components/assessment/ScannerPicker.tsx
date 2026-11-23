/**
 * Scanner selection: one card per descriptor. Shows module, compatible asset
 * types and the seeded profile key; the server's profile list decides what
 * can actually be queued (see `compatibleProfiles`).
 */
import type { ScannerDescriptor } from "../../utils/assessment";
import { assetTypeLabel } from "../../utils/assets";
import { moduleLabel } from "../../utils/scans";
import { StatusBadge } from "../ui/StatusBadge";

interface Props { scanners: readonly ScannerDescriptor[]; selected: ScannerDescriptor; onSelect: (d: ScannerDescriptor) => void; disabled?: boolean }

export function ScannerPicker({ scanners, selected, onSelect, disabled = false }: Props) {
  return (
    <ul className="grid gap-3 md:grid-cols-2" aria-label="Scanners">
      {scanners.map((d) => {
        const on = d.key === selected.key;
        return (
          <li key={d.key}>
            <button type="button" onClick={() => onSelect(d)} disabled={disabled} aria-pressed={on}
                    className={`flex h-full w-full flex-col rounded-card border p-4 text-left transition-colors hover:border-primary/50 disabled:cursor-not-allowed ${on ? "border-primary/60 bg-primary/5" : "border-border bg-surface-base/40"}`}>
              <div className="flex items-start justify-between gap-2">
                <span className="text-sm font-semibold text-text-main">{d.title}</span>
                <StatusBadge status="Integrated" />
              </div>
              <p className="mt-1 text-[11px] text-text-dim">{moduleLabel[d.module]} · adapter <span className="font-mono">{d.scanner}</span> · profile <span className="font-mono">{d.profileKey}</span></p>
              <p className="mt-2 text-xs text-text-muted">{d.tagline}</p>
              <p className="mt-3 text-[11px] text-text-dim">Compatible assets: {d.assetTypes.map((t) => assetTypeLabel[t]).join(", ")}</p>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
