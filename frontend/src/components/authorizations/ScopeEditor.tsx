/**
 * Scope of one authorization: included and excluded project assets.
 *
 * Entries are immutable on the backend — to change a decision, remove the
 * entry and add a new one. Adding or removing invalidates the current
 * approval; the editor says so before every change. Exclusions need a
 * reason (schema rule). Assets come from the project's own inventory; the
 * editor never creates assets and never touches `is_in_scope`.
 */
import { AlertTriangle, Plus, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import type { Asset } from "../../services/assets";
import { addScopeEntry, removeScopeEntry, type Authorization, type ScopeDecision, type ScopeEntry } from "../../services/authorizations";
import { assetTypeLabel } from "../../utils/assets";
import { AUTHORIZATION_LIMITS, authorizationErrorMessage, formatDateTime } from "../../utils/authorizations";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { FormField, Select, Textarea } from "../ui/FormField";
import { EmptyState } from "../ui/States";

interface Props {
  authorization: Authorization;
  entries: ScopeEntry[];
  assets: Asset[];
  canManage: boolean;
  onChanged: () => void;
}

export function ScopeEditor({ authorization, entries, assets, canManage, onChanged }: Props) {
  const toast = useToast();
  const locked = authorization.status === "revoked";
  const hasApproval = Boolean(authorization.current_approval_id);
  const included = entries.filter((e) => e.decision === "included");
  const excluded = entries.filter((e) => e.decision === "excluded");
  const inScope = useMemo(() => new Set(entries.map((e) => e.asset_id)), [entries]);
  const available = useMemo(() => assets.filter((a) => !inScope.has(a.id)), [assets, inScope]);

  const [assetId, setAssetId] = useState("");
  const [decision, setDecision] = useState<ScopeDecision>("included");
  const [reason, setReason] = useState("");
  const [errors, setErrors] = useState<{ asset?: string; reason?: string; banner?: string }>({});
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState<ScopeEntry | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const next: typeof errors = {};
    if (!assetId) next.asset = "Choose an asset from this project.";
    if (decision === "excluded" && !reason.trim()) next.reason = "A reason is required when excluding an asset.";
    if (reason.length > AUTHORIZATION_LIMITS.reason) next.reason = `Reason must be at most ${AUTHORIZATION_LIMITS.reason} characters.`;
    setErrors(next);
    if (Object.keys(next).length) return;
    setBusy(true);
    try {
      await addScopeEntry(authorization.id, { asset_id: assetId, decision, reason: reason.trim() || undefined });
      toast.success(decision === "included" ? "Asset included in scope." : "Asset excluded from scope.", hasApproval ? `Approval v${authorization.current_approval_version} is now invalidated.` : undefined);
      setAssetId(""); setReason(""); setDecision("included");
      onChanged();
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.isValidation && error.fieldErrors.reason) setErrors({ reason: error.fieldErrors.reason });
        else if (error.isValidation && error.fieldErrors.asset_id) setErrors({ asset: error.fieldErrors.asset_id });
        else if (error.status === 409 && /already has a scope entry/i.test(error.detail ?? "")) { setErrors({ asset: authorizationErrorMessage(409, error.detail, "scope") }); onChanged(); }
        else setErrors({ banner: authorizationErrorMessage(error.status, error.detail, "scope") });
      } else setErrors({ banner: "Unexpected error. Please try again." });
    } finally {
      setBusy(false);
    }
  };

  const confirmRemove = async () => {
    if (!removing || removeBusy) return;
    setRemoveBusy(true); setRemoveError(null);
    try {
      await removeScopeEntry(authorization.id, removing.id);
      toast.success("Scope entry removed.", hasApproval ? `Approval v${authorization.current_approval_version} is now invalidated.` : undefined);
      setRemoving(null);
      onChanged();
    } catch (error) {
      const status = error instanceof ApiError ? error.status : null;
      const detail = error instanceof ApiError ? error.detail : null;
      if (status === 404) { toast.error("That entry no longer exists; refreshing."); setRemoving(null); onChanged(); }
      else setRemoveError(authorizationErrorMessage(status, detail, "scope"));
    } finally {
      setRemoveBusy(false);
    }
  };

  return (
    <section aria-labelledby="scope-title" className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <h3 id="scope-title" className="text-xs font-semibold text-text-main">Scope ({entries.length})</h3>
        <span className="text-[11px] text-text-dim">Exclusions override inclusions in every authorization of the project.</span>
      </div>
      {entries.length === 0 && <EmptyState compact title="No scope entries yet">Add the assets this authorization covers. At least one entry is needed before approval.</EmptyState>}
      <div className="grid gap-4 sm:grid-cols-2">
        <EntryList title="Included" rows={included} tone="text-success-fg" Icon={ShieldCheck} canRemove={canManage && !locked} onRemove={(e) => { setRemoveError(null); setRemoving(e); }} />
        <EntryList title="Excluded" rows={excluded} tone="text-critical-fg" Icon={ShieldAlert} canRemove={canManage && !locked} onRemove={(e) => { setRemoveError(null); setRemoving(e); }} />
      </div>

      {canManage && !locked && (
        <form onSubmit={submit} noValidate className="space-y-3 rounded-lg border border-border p-3">
          <h4 className="text-xs font-semibold text-text-main">Add to scope</h4>
          {hasApproval && (
            <p className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-[11px] text-warning-fg">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              Adding or removing an entry invalidates approval v{authorization.current_approval_version}; the scope must be approved again afterwards.
            </p>
          )}
          {errors.banner && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{errors.banner}</p>}
          <FormField label="Asset" required error={errors.asset} hint={available.length === 0 ? "Every registered asset already has an entry, or the project has no assets yet." : "Only assets registered in this project are listed."}>
            {(c) => <Select {...c} value={assetId} onChange={(v) => { setAssetId(v); setErrors((e) => ({ ...e, asset: undefined })); }} placeholder="Select an asset…" disabled={busy || available.length === 0}
                            options={available.map((a) => ({ value: a.id, label: `${a.name} — ${assetTypeLabel[a.asset_type]} · ${a.target}` }))} />}
          </FormField>
          <FormField label="Decision" required>
            {(c) => <Select {...c} value={decision} onChange={(v) => { if (v) setDecision(v); }} disabled={busy}
                            options={[{ value: "included", label: "Included — may be assessed once approved" }, { value: "excluded", label: "Excluded — must never be assessed" }]} />}
          </FormField>
          <FormField label={decision === "excluded" ? "Reason (required for exclusions)" : "Reason (optional)"} required={decision === "excluded"} error={errors.reason}>
            {(c) => <Textarea {...c} value={reason} onChange={(e) => { setReason(e.target.value); setErrors((er) => ({ ...er, reason: undefined })); }} rows={2} maxLength={AUTHORIZATION_LIMITS.reason} disabled={busy} />}
          </FormField>
          <Button size="sm" variant="primary" type="submit" disabled={busy || available.length === 0} icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>
            {busy ? "Saving…" : "Add entry"}
          </Button>
        </form>
      )}
      {locked && <p className="text-[11px] text-text-dim">This authorization is revoked; its scope is frozen.</p>}
      {!canManage && !locked && <p className="text-[11px] text-text-dim">Only administrators can change scope.</p>}

      <ConfirmDialog open={removing !== null} title={removing ? `Remove ${removing.asset_target} from scope?` : "Remove scope entry"} tone="danger"
                     confirmLabel="Remove entry" busy={removeBusy} onConfirm={confirmRemove} onCancel={() => { setRemoving(null); setRemoveError(null); }}>
        <p>The {removing?.decision} entry for this asset will be deleted. {hasApproval ? `Approval v${authorization.current_approval_version} will be invalidated and the scope must be approved again.` : ""}</p>
        {removing?.decision === "excluded" && <p className="mt-2 text-warning-fg">Removing an exclusion may make the asset assessable under another authorization that includes it.</p>}
        {removeError && <p role="alert" className="mt-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">{removeError}</p>}
      </ConfirmDialog>
    </section>
  );
}

function EntryList({ title, rows, tone, Icon, canRemove, onRemove }: {
  title: string; rows: ScopeEntry[]; tone: string; Icon: typeof ShieldCheck; canRemove: boolean; onRemove: (entry: ScopeEntry) => void;
}) {
  return (
    <div>
      <h4 className="flex items-center gap-1.5 text-xs font-semibold text-text-main"><Icon className={`h-3.5 w-3.5 ${tone}`} aria-hidden="true" />{title} ({rows.length})</h4>
      {rows.length === 0 ? <p className="mt-1 text-[11px] text-text-dim">None.</p> : (
        <ul className="mt-2 divide-y divide-border rounded-lg border border-border">
          {rows.map((e) => (
            <li key={e.id} className="flex items-start justify-between gap-3 px-3 py-2 text-xs">
              <span className="min-w-0">
                <span className="block truncate font-mono text-text-main">{e.asset_target}</span>
                <span className="block text-[11px] text-text-dim">{assetTypeLabel[e.asset_type]} · added {formatDateTime(e.created_at)}</span>
                {e.reason && <span className="mt-0.5 block text-[11px] text-text-muted">Reason: {e.reason}</span>}
              </span>
              {canRemove && (
                <Button size="sm" variant="ghost" aria-label={`Remove ${e.asset_target} from scope`} onClick={() => onRemove(e)}
                        icon={<Trash2 className="h-3.5 w-3.5 text-critical-fg" aria-hidden="true" />} />
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
