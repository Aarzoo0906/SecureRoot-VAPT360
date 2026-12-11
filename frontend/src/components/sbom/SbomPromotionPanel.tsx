/**
 * Finding Management for one (vulnerability, component) pair (Phase 2 completion, workstream C).
 *
 * Loads GET .../promotion (eligibility) on demand. Shows existing links (promoted or linked findings), related
 * findings from other scanners, the analyst VEX decision, and - for analysts and admins - the explicit actions:
 *   * Promote: creates (or returns) an ordinary finding through Finding Management. A probable / insufficient match
 *     needs an explicit confirmation and a written reason; nothing is promoted automatically.
 *   * Link: relates the pair to an existing finding without changing it.
 *   * Unlink: removes a manual link (a promotion link is permanent).
 * Every refusal is shown as fixed text (utils/sbomVulnerabilities.promotionErrorMessage); the server decides.
 */
import { CheckCircle2, ExternalLink, Link2, Unlink, Upload } from "lucide-react";
import { useState } from "react";
import { useAuth } from "../../hooks/useAuth";
import { useProject } from "../../hooks/useProject";
import { useResource } from "../../hooks/useResource";
import { projectWritable } from "../../utils/permissions";
import { ApiError } from "../../services/api";
import { listProjectAssets } from "../../services/assets";
import {
  getPromotionEligibility, linkFinding, promoteVulnerability, unlinkFinding, type PromotionEligibility,
} from "../../services/sbomVulnerabilities";
import { canPromote, MATCH_CLASS_VIEW, MIN_PROMOTION_REASON, promotionErrorMessage, unlinkedAssetOptions } from "../../utils/sbomVulnerabilities";
import { Button } from "../ui/Button";
import { FormField, Select, Textarea } from "../ui/FormField";
import { ResourceState } from "../ui/States";

interface Props {
  vulnId: string;
  identityKey: string;
  projectId: string;
  label: string;
  onOpenFinding: (findingId: string) => void;
}

export function SbomPromotionPanel({ vulnId, identityKey, projectId, label, onOpenFinding }: Props) {
  const [open, setOpen] = useState(false);
  return (
    <details className="rounded-lg border border-border bg-surface-raised/40" onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-text-main">Finding Management · {label}</summary>
      {open && <Body vulnId={vulnId} identityKey={identityKey} projectId={projectId} onOpenFinding={onOpenFinding} />}
    </details>
  );
}

function errorText(error: unknown): string {
  return error instanceof ApiError ? promotionErrorMessage(error.raw ?? error.detail, error.status) : promotionErrorMessage(null);
}

type Message = { tone: "ok" | "error"; text: string } | null;

function Body({ vulnId, identityKey, projectId, onOpenFinding }: Omit<Props, "label">) {
  const { user } = useAuth();
  const { project } = useProject();
  // Promotion and linking need project write; the selected project must be the one this panel acts on.
  const canAct = canPromote(user?.role) && project?.id === projectId && projectWritable(project);
  const eligibility = useResource(`sbom-promotion:${projectId}:${vulnId}:${identityKey}`,
                                  (signal) => getPromotionEligibility(vulnId, projectId, identityKey, signal));
  // Kept here, outside the reloading content, so a result survives the eligibility reload that follows a change.
  const [message, setMessage] = useState<Message>(null);
  return (
    <div className="space-y-3 border-t border-border px-3 py-3 text-xs">
      <ResourceState state={eligibility.state} onRetry={eligibility.reload} compact>
        {(e) => <Content e={e} canAct={canAct} projectId={projectId} vulnId={vulnId} identityKey={identityKey}
                         onChanged={eligibility.reload} onOpenFinding={onOpenFinding} onMessage={setMessage} />}
      </ResourceState>
      {message && (
        <p role={message.tone === "error" ? "alert" : "status"} className={message.tone === "error" ? "text-critical-fg" : "text-emerald-300"}>
          {message.text}
        </p>
      )}
    </div>
  );
}

function Content({ e, canAct, projectId, vulnId, identityKey, onChanged, onOpenFinding, onMessage: setMessage }: {
  e: PromotionEligibility; canAct: boolean; projectId: string; vulnId: string; identityKey: string; onChanged: () => void;
  onOpenFinding: (id: string) => void; onMessage: (message: Message) => void;
}) {
  const [assetId, setAssetId] = useState<string>(e.candidate_assets.length === 1 ? e.candidate_assets[0].id : "");
  // No SBOM of this component is linked to an asset: the analyst chooses one of the project's assets explicitly.
  const projectAssets = useResource(`sbom-promotion-assets:${projectId}`, (signal) => listProjectAssets(projectId, {}, signal),
                                    { enabled: canAct && e.candidate_assets.length === 0 });
  // D-05: an asset that already has a link for this pair is not offered again; other assets stay promotable.
  const assetOptions = unlinkedAssetOptions(e.candidate_assets.length
    ? e.candidate_assets.map((a) => ({ value: a.id, label: `${a.name} (${a.target})` }))
    : (projectAssets.data ?? []).map((a) => ({ value: a.id, label: `${a.name} (${a.target})` })), e.links);
  const furtherAsset = e.links.length > 0;
  const selectedAsset = assetOptions.some((o) => o.value === assetId) ? assetId : "";   // a just-linked asset drops out
  const [confirmed, setConfirmed] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (action: () => Promise<string>) => {
    setBusy(true);
    setMessage(null);
    try {
      setMessage({ tone: "ok", text: await action() });
      onChanged();
    } catch (error) {
      setMessage({ tone: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  };
  const reasonOk = reason.trim().length >= MIN_PROMOTION_REASON;
  const promote = (allowRelated = false) => run(async () => {
    const result = await promoteVulnerability(vulnId, projectId, {
      identityKey, assetId: selectedAsset || null, reason: reason.trim() || null, confirmUncertain: e.requires_confirmation && confirmed,
      allowRelated });
    return result.created ? "Finding created in Finding Management." : "Already promoted: the existing finding is linked.";
  });

  return (
    <>
      <p className="text-text-muted">
        Match: <span className="text-text-main">{MATCH_CLASS_VIEW[e.match_class].label}</span>
        {e.vex && <> · Analyst VEX: <span className="text-text-main">{e.vex.effective_status?.replace(/_/g, " ") ?? `none (${e.vex.review_state.replace(/_/g, " ")})`}</span></>}
      </p>
      {e.links.length > 0 && (
        <div>
          <p className="font-medium text-text-main">Linked findings</p>
          <ul className="mt-1 space-y-1">
            {e.links.map((l) => (
              <li key={l.id} className="flex flex-wrap items-center gap-2">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />
                <span className="text-text-main break-words">{l.finding?.title ?? l.finding_id}</span>
                <span className="text-text-dim">{l.link_kind === "promoted" ? "promoted" : "linked"} · {l.finding?.status ?? ""}</span>
                <Button size="sm" variant="ghost" onClick={() => onOpenFinding(l.finding_id)} aria-label="Open finding"
                        icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>Finding</Button>
                {canAct && l.link_kind === "linked" && (
                  <Button size="sm" variant="ghost" disabled={busy} aria-label="Remove link"
                          onClick={() => run(async () => { await unlinkFinding(l.id, projectId); return "Link removed."; })}
                          icon={<Unlink className="h-3.5 w-3.5" aria-hidden="true" />}>Unlink</Button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {e.related_findings.length > 0 && (
        <div>
          <p className="font-medium text-text-main">Existing findings naming {e.cve_ids.join(", ") || "this vulnerability"}</p>
          <ul className="mt-1 space-y-1">
            {e.related_findings.map((f) => (
              <li key={f.id} className="flex flex-wrap items-center gap-2">
                <span className="text-text-main break-words">{f.title}</span>
                <span className="text-text-dim">{f.scanner} · {f.status}</span>
                <Button size="sm" variant="ghost" onClick={() => onOpenFinding(f.id)} aria-label="Open finding"
                        icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>Finding</Button>
                {canAct && (
                  <Button size="sm" variant="secondary" disabled={busy} aria-label={`Link to ${f.title}`}
                          onClick={() => run(async () => { await linkFinding(vulnId, projectId, identityKey, f.id, reasonOk ? reason : null); return "Linked to the existing finding."; })}
                          icon={<Link2 className="h-3.5 w-3.5" aria-hidden="true" />}>Link</Button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {e.blocked_by_vex && (
        <p role="status" className="text-amber-300">
          An analyst decided this component is {e.vex?.effective_status?.replace(/_/g, " ")}; it is not promoted. Reopen the VEX decision to reassess.
        </p>
      )}
      {canAct && !e.blocked_by_vex && (!furtherAsset || assetOptions.length > 0) && (
        <div className="space-y-2">
          {furtherAsset && <p className="font-medium text-text-main">Promote for another asset</p>}
          {(furtherAsset || e.candidate_assets.length !== 1) && (
            <FormField label="Asset of the finding" hint={e.candidate_assets.length ? "The component is in SBOMs of several assets."
              : "No SBOM of this component is linked to an asset: choose the project asset the finding belongs to."}>
              {(field) => <Select {...field} value={selectedAsset} placeholder="Choose an asset" options={assetOptions}
                                  onChange={(v) => setAssetId(v)} />}
            </FormField>
          )}
          {e.requires_confirmation && (
            <label className="flex items-start gap-2 text-text-main">
              <input type="checkbox" checked={confirmed} onChange={(ev) => setConfirmed(ev.target.checked)} className="mt-0.5" />
              <span>This match is not confirmed. I reviewed it and confirm the component is affected.</span>
            </label>
          )}
          <FormField label={e.requires_confirmation ? "Reason (required)" : "Reason (optional)"} hint={`At least ${MIN_PROMOTION_REASON} characters; stored with the link and the finding evidence.`}>
            {(field) => <Textarea {...field} rows={2} maxLength={1000} value={reason} onChange={(ev) => setReason(ev.target.value)} />}
          </FormField>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="primary" disabled={busy || (!selectedAsset && (furtherAsset || e.candidate_assets.length !== 1)) || (e.requires_confirmation && (!confirmed || !reasonOk))}
                    onClick={() => promote(false)} icon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}>Promote to finding</Button>
            {e.related_findings.length > 0 && (
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => promote(true)}>Create a separate finding anyway</Button>
            )}
          </div>
        </div>
      )}
      {!canAct && e.links.length === 0 && <p className="text-text-dim">Analysts and admins can promote this match to Finding Management.</p>}
    </>
  );
}
