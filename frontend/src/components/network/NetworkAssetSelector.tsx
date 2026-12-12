/**
 * Step 1 — pick a network asset of the active project. Only the asset types
 * the Nmap adapter accepts *and* the API can register are listed (domain,
 * IP address, network range). The authorization column is the backend's
 * own decision for module "network" (`GET /assets/{id}/authorization-status`),
 * fetched per asset; nothing is computed client-side.
 */
import { ShieldAlert, ShieldCheck } from "lucide-react";
import type { Asset, AssetAuthorizationStatus } from "../../services/assets";
import { assetTypeLabel, decisionLabel } from "../../utils/assets";
import { checkRange } from "../../utils/network";
import { Table, type Column } from "../ui/Table";

export type DecisionMap = Record<string, AssetAuthorizationStatus>;

interface Props {
  assets: Asset[];
  decisions: DecisionMap | null;        // null while loading
  decisionsError: string | null;
  selectedId: string | null;
  onSelect: (asset: Asset) => void;
  disabled?: boolean;
}

export function NetworkAssetSelector({ assets, decisions, decisionsError, selectedId, onSelect, disabled = false }: Props) {
  const columns: Column<Asset, "asset" | "type" | "size" | "authorization">[] = [
    { key: "asset", header: "Asset", className: "max-w-xs", render: (a) => <><p className="truncate text-text-main">{a.name}</p><p className="truncate font-mono text-[11px] text-text-dim">{a.target}</p></> },
    { key: "type", header: "Type", hideBelow: "sm", className: "text-text-muted", render: (a) => assetTypeLabel[a.asset_type] },
    { key: "size", header: "Addresses", hideBelow: "md", className: "text-text-muted", render: (a) => {
      if (a.asset_type !== "network_range") return "1";
      const r = checkRange(a.target);
      return r.addresses === null ? "—" : r.tooLarge ? <span className="text-warning-fg">{r.addresses} (over the /{r.version === 6 ? 120 : 24} cap)</span> : String(r.addresses);
    } },
    { key: "authorization", header: "Authorization (backend)", render: (a) => {
      if (decisionsError) return <span className="text-xs text-critical-fg">unavailable</span>;
      const d = decisions?.[a.id];
      if (!d) return <span className="text-xs text-text-dim">evaluating…</span>;
      return (
        <span className={`inline-flex items-center gap-1 text-xs ${d.approved ? "text-success-fg" : "text-warning-fg"}`}>
          {d.approved ? <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" /> : <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />}
          {decisionLabel[d.reason] ?? d.reason}
          {d.authorization_reference && <span className="font-mono text-text-dim"> · {d.authorization_reference}</span>}
        </span>
      );
    } },
  ];
  return (
    <div className={disabled ? "pointer-events-none opacity-60" : ""} aria-disabled={disabled}>
      <Table rows={assets} columns={columns} rowKey={(a) => a.id} caption="Network assets of the selected project" selectedKey={selectedId} onRowClick={onSelect} dense />
      {decisionsError && <p role="alert" className="px-5 py-2 text-xs text-critical-fg">Authorization status could not be loaded: {decisionsError}</p>}
    </div>
  );
}
