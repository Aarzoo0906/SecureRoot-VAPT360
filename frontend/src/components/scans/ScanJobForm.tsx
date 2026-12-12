/**
 * Queue a scan job: project (from context) → asset → profile → backend
 * authorization decision → review → submit.
 *
 * Eligibility is never decided here: profiles are offered only when the
 * server listed the asset's type in `supported_asset_types`, the
 * authorization decision comes from `GET /assets/{id}/authorization-status?module=`,
 * and `POST /projects/{id}/scan-jobs` re-validates everything (asset/project,
 * profile, scope, approval) and refuses with 409/422 regardless of what the
 * form shows. A queued job executes only if a worker process is running.
 */
import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { useProject } from "../../hooks/useProject";
import { useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import { MAX_ASSET_PAGE, getAssetAuthorizationStatus, listProjectAssets, type Asset } from "../../services/assets";
import { createScanJob, type ScanJob } from "../../services/scanJobs";
import { listScanProfiles, type ScanProfile } from "../../services/scanProfiles";
import { assetTypeLabel, decisionLabel } from "../../utils/assets";
import { runExclusive } from "../../utils/exclusive";
import { configSummary, moduleLabel, profilesForAsset, scanJobErrorMessage } from "../../utils/scans";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Select } from "../ui/FormField";
import { ResourceState } from "../ui/States";

interface Props {
  onClose: () => void;
  onQueued: (job: ScanJob) => void;
  onOpenProjects: () => void;
  /** Preselect an asset (e.g. opened from the Assets page). */
  initialAssetId?: string | null;
}

export function ScanJobForm({ onClose, onQueued, onOpenProjects, initialAssetId = null }: Props) {
  const toast = useToast();
  const { projectId, project } = useProject();
  const [assetId, setAssetId] = useState(initialAssetId ?? "");
  const [profileId, setProfileId] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Synchronous re-entry guard: two clicks in one tick both see the stale `busy` state.
  const inFlight = useRef(false);

  const assets = useResource(`assets:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal), { enabled: projectId !== null });
  const profiles = useResource("scan-profiles", (signal) => listScanProfiles({}, signal));
  const asset: Asset | null = useMemo(() => (assets.data ?? []).find((a) => a.id === assetId) ?? null, [assets.data, assetId]);
  const eligible = useMemo(() => profilesForAsset(profiles.data ?? [], asset), [profiles.data, asset]);
  const profile: ScanProfile | null = useMemo(() => eligible.find((p) => p.id === profileId) ?? null, [eligible, profileId]);

  // The authoritative answer for this asset under this profile's module.
  const decision = useResource(
    `decision:${asset?.id ?? ""}:${profile?.module ?? ""}`,
    (signal) => getAssetAuthorizationStatus(asset!.id, profile!.module, signal),
    { enabled: asset !== null && profile !== null },
  );
  const approved = decision.data?.approved === true;

  const pickAsset = (id: string) => { setAssetId(id); setProfileId(""); setConfirmed(false); setError(null); };
  const pickProfile = (id: string) => { setProfileId(id); setConfirmed(false); setError(null); };

  const submit = () => {
    if (!projectId || !asset || !profile || !confirmed || busy) return;
    void runExclusive(inFlight, async () => {
      setBusy(true); setError(null);
      try {
        const job = await createScanJob(projectId, { asset_id: asset.id, profile_id: profile.id });
        toast.success(`Scan job queued for ${asset.name}.`, `${profile.name} · it runs only when a worker is available and re-validates the authorization first.`);
        onQueued(job);
      } catch (err) {
        const status = err instanceof ApiError ? err.status : null;
        const detail = err instanceof ApiError ? err.detail : null;
        setError(scanJobErrorMessage(status, detail, "create"));
        if (status === 409 || status === 422) decision.reload();   // show the server's current view
      } finally {
        setBusy(false);
      }
    });
  };

  const steps = [
    { n: 1, label: "Project", done: Boolean(projectId) },
    { n: 2, label: "Asset", done: Boolean(asset) },
    { n: 3, label: "Profile", done: Boolean(profile) },
    { n: 4, label: "Authorization", done: approved },
    { n: 5, label: "Review", done: confirmed },
  ];

  return (
    <Drawer open onClose={onClose} size="lg" closeDisabled={busy} title="Queue a scan job"
            description={project ? `Project: ${project.name}` : "Choose a project first"}
            footer={
              <>
                <Button size="sm" variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
                <Button size="sm" variant="primary" onClick={submit} disabled={busy || !projectId || !asset || !profile || !approved || !confirmed}>
                  {busy ? "Queuing…" : "Queue scan job"}
                </Button>
              </>
            }>
      <ol className="mb-4 flex flex-wrap gap-2 text-[11px]" aria-label="Steps">
        {steps.map((s) => (
          <li key={s.n} className={`rounded-full border px-2 py-0.5 ${s.done ? "border-success/40 bg-success/10 text-success-fg" : "border-border text-text-dim"}`}>{s.n}. {s.label}</li>
        ))}
      </ol>

      {!projectId ? (
        <div className="rounded-lg border border-border p-4 text-sm text-text-muted">
          <p>Scan jobs belong to a project. Select one in the project switcher or open a project and choose “Open in context”.</p>
          <Button size="sm" className="mt-3" onClick={onOpenProjects}>Go to Projects</Button>
        </div>
      ) : (
        <div className="space-y-5 text-sm">
          <ResourceState state={assets.state} onRetry={assets.reload} compact isEmpty={(rows) => rows.length === 0}
                         empty={<p className="rounded-lg border border-border p-3 text-xs text-text-muted">This project has no assets. Register one on the Assets page first.</p>}>
            {(rows) => (
              <FormField label="2. Asset" required hint="Only assets registered in the selected project are listed.">
                {(c) => <Select {...c} value={assetId} onChange={pickAsset} placeholder="Select an asset…" disabled={busy}
                                options={rows.map((a) => ({ value: a.id, label: `${a.name} — ${assetTypeLabel[a.asset_type]} · ${a.target}${a.is_in_scope ? " · approved scope" : ""}` }))} />}
              </FormField>
            )}
          </ResourceState>

          {asset && (
            <ResourceState state={profiles.state} onRetry={profiles.reload} compact>
              {() => eligible.length === 0 ? (
                <p className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs text-warning-fg">
                  No enabled scan profile supports {assetTypeLabel[asset.asset_type].toLowerCase()} assets.
                </p>
              ) : (
                <FormField label="3. Scan profile" required hint="Profiles whose supported asset types (as reported by the server) include this asset's type.">
                  {(c) => <Select {...c} value={profileId} onChange={pickProfile} placeholder="Select a profile…" disabled={busy}
                                  options={eligible.map((p) => ({ value: p.id, label: `${p.name} — ${moduleLabel[p.module]} · ${p.scanner_adapter}${p.adapter_implemented ? "" : " (adapter not implemented)"}` }))} />}
                </FormField>
              )}
            </ResourceState>
          )}

          {asset && profile && (
            <section aria-labelledby="decision-title" className="rounded-lg border border-border p-4">
              <h3 id="decision-title" className="text-xs font-semibold text-text-main">4. Authorization decision (from the backend)</h3>
              <ResourceState state={decision.state} onRetry={decision.reload} compact>
                {(d) => (
                  <div className="mt-2 space-y-1 text-xs">
                    <p className={`flex items-center gap-1.5 font-medium ${d.approved ? "text-success-fg" : "text-warning-fg"}`}>
                      {d.approved ? <ShieldCheck className="h-4 w-4" aria-hidden="true" /> : <ShieldAlert className="h-4 w-4" aria-hidden="true" />}
                      {decisionLabel[d.reason] ?? d.reason}
                    </p>
                    <p className="text-text-muted">{d.detail}</p>
                    {d.authorization_reference && <p className="text-text-dim">Authorization <span className="font-mono text-text-main">{d.authorization_reference}</span>{d.approval_version != null && <> · approval v{d.approval_version}</>} · module {moduleLabel[profile.module]}</p>}
                    {!d.approved && <p className="text-text-dim">The server will refuse the job until this changes. Fix it on the Authorizations page; this form cannot override it.</p>}
                  </div>
                )}
              </ResourceState>
            </section>
          )}

          {asset && profile && approved && (
            <section aria-labelledby="review-title" className="rounded-lg border border-border p-4">
              <h3 id="review-title" className="text-xs font-semibold text-text-main">5. Review</h3>
              <dl className="mt-2 grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-xs">
                <dt className="text-text-dim">Project</dt><dd className="text-text-main">{project?.name}</dd>
                <dt className="text-text-dim">Asset</dt><dd className="font-mono text-text-main">{asset.target} <span className="font-sans text-text-dim">({assetTypeLabel[asset.asset_type]})</span></dd>
                <dt className="text-text-dim">Profile</dt><dd className="text-text-main">{profile.name} <span className="text-text-dim">· {profile.scanner_adapter}</span></dd>
                <dt className="text-text-dim">Module</dt><dd className="text-text-main">{moduleLabel[profile.module]}</dd>
                <dt className="text-text-dim">Configuration</dt><dd className="text-text-main">{configSummary(profile.config).join(" · ") || "profile defaults"}</dd>
                <dt className="text-text-dim">Decision</dt><dd className="text-success-fg">approved{decision.data?.authorization_reference ? ` under ${decision.data.authorization_reference} v${decision.data.approval_version}` : ""}</dd>
              </dl>
              {!profile.adapter_implemented && (
                <p className="mt-2 flex items-start gap-2 text-[11px] text-warning-fg"><AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />This profile's scanner is registered but not implemented in this release; the server will not queue it.</p>
              )}
              <label className="mt-3 flex items-start gap-2 text-xs text-text-main">
                <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} disabled={busy} className="mt-0.5" />
                <span>I confirm this target is covered by the approved authorization above and the scan may be queued. The worker re-validates before execution.</span>
              </label>
            </section>
          )}

          {error && <p role="alert" className="flex items-start gap-2 rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />{error}</p>}
          {confirmed && approved && !error && <p className="flex items-center gap-1.5 text-[11px] text-text-dim"><CheckCircle2 className="h-3.5 w-3.5 text-success-fg" aria-hidden="true" />Ready to queue.</p>}
        </div>
      )}
    </Drawer>
  );
}
