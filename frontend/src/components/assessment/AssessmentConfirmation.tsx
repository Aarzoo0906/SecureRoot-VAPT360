/**
 * Final confirmation before `POST /projects/{id}/scan-jobs` (body:
 * `{asset_id, profile_id}` only). Restates project, asset, scanner, profile,
 * the backend decision, the configuration and every warning; Confirm stays
 * disabled until the user acknowledges and only while the decision is
 * approved. `busy` is held by the caller for the whole request.
 */
import { AlertTriangle } from "lucide-react";
import { useState } from "react";
import type { Asset, AssetAuthorizationStatus } from "../../services/assets";
import type { ScanProfile } from "../../services/scanProfiles";
import type { ScannerDescriptor } from "../../utils/assessment";
import { assetTypeLabel } from "../../utils/assets";
import { ConfirmDialog } from "../ui/ConfirmDialog";

interface Props {
  open: boolean;
  scanner: ScannerDescriptor;
  projectName: string;
  asset: Asset;
  profile: ScanProfile;
  decision: AssetAuthorizationStatus;
  warnings: readonly string[];
  busy: boolean;
  error: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}

export function AssessmentConfirmation({ open, scanner, projectName, asset, profile, decision, warnings, busy, error, onConfirm, onCancel }: Props) {
  const [acknowledged, setAcknowledged] = useState(false);
  const rows = scanner.describeConfig(profile.config);
  return (
    <ConfirmDialog open={open} title={`Queue this ${scanner.shortName} assessment?`} confirmLabel={busy ? "Queuing…" : "Queue assessment"} busy={busy}
                   confirmDisabled={!acknowledged || !decision.approved} onConfirm={onConfirm} onCancel={() => { setAcknowledged(false); onCancel(); }}>
      <dl className="grid grid-cols-[8.5rem_1fr] gap-x-3 gap-y-1 text-xs">
        <dt className="text-text-dim">Project</dt><dd className="text-text-main">{projectName}</dd>
        <dt className="text-text-dim">Asset</dt><dd className="text-text-main">{asset.name} <span className="break-all font-mono text-text-dim">{asset.target}</span></dd>
        <dt className="text-text-dim">Asset type</dt><dd className="text-text-main">{assetTypeLabel[asset.asset_type]}</dd>
        <dt className="text-text-dim">Scanner</dt><dd className="text-text-main">{scanner.title} <span className="font-mono text-text-dim">{scanner.scanner}</span></dd>
        <dt className="text-text-dim">Profile</dt><dd className="text-text-main">{profile.name} <span className="font-mono text-text-dim">{profile.key}</span></dd>
        <dt className="text-text-dim">Authorization</dt>
        <dd className={decision.approved ? "text-success-fg" : "text-warning-fg"}>
          {decision.approved ? "approved" : "not approved"}{decision.authorization_reference ? <> under <span className="font-mono">{decision.authorization_reference}</span></> : null}
          {decision.approval_version != null ? ` · approval v${decision.approval_version}` : ""}
        </dd>
        <dt className="text-text-dim">Configuration</dt><dd className="text-text-main">{rows.map((r) => `${r.label}: ${r.value}`).join(" · ")}</dd>
      </dl>
      {warnings.length > 0 && (
        <ul className="mt-3 space-y-2" aria-label="Warnings">
          {warnings.map((w) => <li key={w} className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-[11px] text-warning-fg"><AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />{w}</li>)}
        </ul>
      )}
      <label className="mt-3 flex items-start gap-2 text-xs text-text-main">
        <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} disabled={busy} className="mt-0.5" />
        <span>I confirm this target is covered by the authorization above, I have read the scanner's scope and safety warnings, and the assessment may be queued. The worker re-validates the authorization before anything runs.</span>
      </label>
      {error && <p role="alert" className="mt-3 rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{error}</p>}
    </ConfirmDialog>
  );
}
