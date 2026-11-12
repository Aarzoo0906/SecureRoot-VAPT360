/**
 * Scan Center: the read-only catalogue of scan profiles (seeded by
 * migration; no create/edit/delete over HTTP) plus the entry point to queue
 * a job. Everything shown comes from `GET /scan-profiles`; "Integrated" vs
 * "Planned" is the server's `adapter_implemented` flag.
 */
import { Play, Radar, RefreshCw } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { ScanJobForm } from "../components/scans/ScanJobForm";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Drawer } from "../components/ui/Drawer";
import { FilterSelect } from "../components/ui/FormField";
import { EmptyState, LoadingState, ResourceState } from "../components/ui/States";
import { StatusBadge } from "../components/ui/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { useProject } from "../hooks/useProject";
import { useResource } from "../hooks/useResource";
import type { ScanModule } from "../services/assets";
import { canChangeFindings } from "../services/auth";
import { listScanProfiles, type ScanProfile } from "../services/scanProfiles";
import { assetTypeLabel } from "../utils/assets";
import { formatDateTime } from "../utils/findings";
import { configSummary, moduleLabel } from "../utils/scans";

const MODULES: ScanModule[] = ["web", "api", "mobile", "network", "public_cloud", "private_cloud"];

interface Props {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  onOpenProjects: () => void;
  onJobQueued: (jobId: string) => void;
}

export function ScanProfilesPage({ selectedId, onSelect, onOpenProjects, onJobQueued }: Props) {
  const { user } = useAuth();
  const { projectId } = useProject();
  const canQueue = canChangeFindings(user); // analyst or admin — same guard as POST /projects/{id}/scan-jobs
  const [module, setModule] = useState<ScanModule | "">("");
  const [includeDisabled, setIncludeDisabled] = useState(false);
  const [queueing, setQueueing] = useState(false);
  const profiles = useResource(`scan-profiles:${module}:${includeDisabled}`, (signal) => listScanProfiles({ module, include_disabled: includeDisabled }, signal), { keepPreviousOnReload: true });
  const rows = useMemo(() => profiles.data ?? [], [profiles.data]);
  const selected = rows.find((p) => p.id === selectedId) ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-text-main">Scan Center</h2>
          <p className="mt-1 text-sm text-text-muted">Scan profiles are the approved, bounded ways a tool may be run. They are defined by the platform and cannot be edited here.</p>
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={profiles.reload} icon={<RefreshCw className={`h-3.5 w-3.5 ${profiles.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
          {canQueue && <Button size="sm" variant="primary" onClick={() => setQueueing(true)} icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}>Queue scan job</Button>}
        </div>
      </div>
      {!projectId && canQueue && (
        <p className="rounded-lg border border-border bg-surface-card px-3 py-2 text-xs text-text-muted">No project selected — you can browse profiles, but queueing a job needs a project in context.</p>
      )}

      <Card>
        <div className="flex flex-wrap items-end gap-3 px-5 py-3">
          <FilterSelect<ScanModule> label="Module" value={module} onChange={setModule} placeholder="All modules" options={MODULES.map((m) => ({ value: m, label: moduleLabel[m] }))} />
          <label className="flex items-center gap-2 pb-1.5 text-xs text-text-muted"><input type="checkbox" checked={includeDisabled} onChange={(e) => setIncludeDisabled(e.target.checked)} />Include disabled</label>
          {profiles.state.kind === "ready" && <p className="text-xs text-text-muted" aria-live="polite">{rows.length} profile{rows.length === 1 ? "" : "s"}</p>}
        </div>
        <ResourceState state={profiles.state} onRetry={profiles.reload} loading={<LoadingState>Loading scan profiles…</LoadingState>} isEmpty={(r) => r.length === 0}
                       empty={<EmptyState icon={<Radar className="h-6 w-6" aria-hidden="true" />} title="No scan profiles">The platform seeds profiles by migration; none match this filter.</EmptyState>}>
          {(list) => (
            <ul className="grid gap-4 p-5 sm:grid-cols-2 xl:grid-cols-3" aria-label="Scan profiles">
              {list.map((p) => <ProfileCard key={p.id} profile={p} selected={p.id === selectedId} onOpen={() => onSelect(p.id)} />)}
            </ul>
          )}
        </ResourceState>
      </Card>

      {selected && <ProfileDrawer profile={selected} onClose={() => onSelect(null)} canQueue={canQueue} onQueue={() => setQueueing(true)} />}
      {queueing && <ScanJobForm onClose={() => setQueueing(false)} onOpenProjects={onOpenProjects} onQueued={(job) => { setQueueing(false); onJobQueued(job.id); }} />}
    </div>
  );
}

function ProfileCard({ profile, selected, onOpen }: { profile: ScanProfile; selected: boolean; onOpen: () => void }) {
  return (
    <li>
      <button type="button" onClick={onOpen} aria-pressed={selected}
              className={`flex h-full w-full flex-col rounded-card border p-4 text-left transition-colors hover:border-primary/50 ${selected ? "border-primary/60 bg-primary/5" : "border-border bg-surface-base/40"}`}>
        <div className="flex items-start justify-between gap-2">
          <span className="text-sm font-semibold text-text-main">{profile.name}</span>
          <StatusBadge status={!profile.is_enabled ? "Not configured" : profile.adapter_implemented ? "Integrated" : "Planned"} />
        </div>
        <p className="mt-1 text-[11px] text-text-dim">{moduleLabel[profile.module]} · {profile.scanner_adapter} · <span className="font-mono">{profile.key}</span></p>
        {profile.description && <p className="mt-2 line-clamp-3 text-xs text-text-muted">{profile.description}</p>}
        <p className="mt-3 text-[11px] text-text-dim">Assets: {profile.supported_asset_types.map((t) => assetTypeLabel[t as keyof typeof assetTypeLabel] ?? t).join(", ") || "—"}</p>
      </button>
    </li>
  );
}

function ProfileDrawer({ profile, onClose, canQueue, onQueue }: { profile: ScanProfile; onClose: () => void; canQueue: boolean; onQueue: () => void }) {
  return (
    <Drawer open onClose={onClose} title={profile.name} description={`${moduleLabel[profile.module]} · adapter ${profile.scanner_adapter}`}
            footer={canQueue && profile.is_enabled ? <Button size="sm" variant="primary" onClick={onQueue} icon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}>Queue a job with this module</Button> : undefined}>
      <div className="space-y-4 text-sm">
        <div className="flex flex-wrap gap-2">
          <StatusBadge status={!profile.is_enabled ? "Not configured" : profile.adapter_implemented ? "Integrated" : "Planned"} />
          {!profile.adapter_implemented && <span className="text-xs text-amber-200">The adapter is registered but refuses to run; jobs queued with it fail at the worker.</span>}
        </div>
        {profile.description && <p className="text-xs text-text-muted">{profile.description}</p>}
        <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-[10rem_1fr]">
          {([
            ["Key", <span className="font-mono">{profile.key}</span>],
            ["Module", moduleLabel[profile.module]],
            ["Scanner adapter", <span className="font-mono">{profile.scanner_adapter}</span>],
            ["Supported asset types", profile.supported_asset_types.map((t) => assetTypeLabel[t as keyof typeof assetTypeLabel] ?? t).join(", ") || "—"],
            ["Configuration", <ul className="space-y-0.5">{configSummary(profile.config).map((line) => <li key={line}>{line}</li>)}</ul>],
            ["Enabled", profile.is_enabled ? "yes" : "no"],
            ["Updated", formatDateTime(profile.updated_at)],
          ] as [string, ReactNode][]).map(([k, v]) => (
            <div key={k} className="contents"><dt className="text-text-dim">{k}</dt><dd className="break-words text-text-main">{v}</dd></div>
          ))}
        </dl>
        <p className="rounded-lg border border-border p-3 text-[11px] text-text-dim">
          A profile bounds what the tool may do (mode, depth, rate, duration). It is not a penetration test: it runs the listed tool with these limits against one approved asset, and findings are what that tool reports.
        </p>
      </div>
    </Drawer>
  );
}
