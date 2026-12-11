/**
 * Container registries of the organisation (Phase 3, module "container-scanning").
 *
 * Every tenant role reads the list; only Organisation Admins add, change or remove a registry (server-enforced).
 * A registry can be scanned only when it is registered here, enabled, AND on the platform operator's allowlist.
 * Private registries name a credential REFERENCE: the operator mounts the secret file into the scanner worker; no
 * password or token is ever entered, stored or shown in VAPT360.
 */
import { Info, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { SbomPageHeader } from "../components/sbom/SbomCommon";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input, Select } from "../components/ui/FormField";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table, type Column } from "../components/ui/Table";
import { useAuth } from "../hooks/useAuth";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import {
  createRegistry, deleteRegistry, getRegistry, listRegistries, updateRegistry, type ContainerRegistry, type RegistryActivityJob,
  type RegistryAuthMode, type RegistryInput,
} from "../services/container";
import { pullErrorHint, registryErrorMessage, validateRegistryForm } from "../utils/container";
import { formatDateTime } from "../utils/findings";
import { can } from "../utils/permissions";

const EMPTY: RegistryInput = { name: "", host: "", auth_mode: "anonymous", credential_ref: null, is_enabled: true };

export function ContainerRegistriesPage({ onOpenImages }: { onOpenImages: () => void }) {
  const { user } = useAuth();
  const toast = useToast();
  const canManage = can(user?.role, "manageRegistries");
  const registries = useResource("container-registries", (signal) => listRegistries(signal), { keepPreviousOnReload: true });
  const [editor, setEditor] = useState<{ mode: "create" } | { mode: "edit"; registry: ContainerRegistry } | null>(null);
  const [removing, setRemoving] = useState<ContainerRegistry | null>(null);
  const [detail, setDetail] = useState<ContainerRegistry | null>(null);
  const [busy, setBusy] = useState(false);

  const remove = async () => {
    if (!removing) return;
    setBusy(true);
    try {
      await deleteRegistry(removing.id);
      toast.success(`Registry ${removing.host} removed.`);
      setRemoving(null);
      registries.reload();
    } catch (error) {
      toast.error(registryErrorMessage(error instanceof Error ? error.message : null,
                                      error instanceof ApiError ? error.message : "The registry could not be removed."));
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<ContainerRegistry>[] = [
    { key: "name", header: "Registry", render: (r) => (
      <div className="min-w-0"><p className="truncate font-medium text-text-main">{r.name}</p>
        <p className="truncate font-mono text-xs text-text-muted">{r.host}</p></div>) },
    { key: "auth", header: "Authentication", render: (r) => (r.auth_mode === "anonymous" ? "Anonymous (public images)"
      : <span>Operator secret <span className="font-mono text-xs">{r.credential_ref}</span></span>) },
    { key: "state", header: "State", render: (r) => (
      <div className="flex flex-col text-xs">
        <span className={r.is_enabled ? "text-emerald-300" : "text-text-muted"}>{r.is_enabled ? "Enabled" : "Disabled"}</span>
        <span className={r.operator_allowed ? "text-emerald-300" : "text-amber-300"}>
          {r.operator_allowed ? "Allowed by operator" : "Not on operator allowlist"}</span>
      </div>) },
    { key: "updated", header: "Updated", render: (r) => new Date(r.updated_at).toLocaleString(), hideBelow: "lg" },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => (
      <div className="flex justify-end gap-1">
        <Button size="sm" variant="ghost" aria-label={`Details of ${r.host}`} onClick={() => setDetail(r)}
                icon={<Info className="h-3.5 w-3.5" aria-hidden="true" />}>Details</Button>
        {canManage && <>
        <Button size="sm" variant="ghost" aria-label={`Edit ${r.host}`} onClick={() => setEditor({ mode: "edit", registry: r })}
                icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>
        <Button size="sm" variant="ghost" aria-label={`Remove ${r.host}`} onClick={() => setRemoving(r)}
                icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}>Remove</Button>
        </>}
      </div>) },
  ];

  return (
    <div className="space-y-4">
      <SbomPageHeader title="Container Registries"
        description="Registries your organisation scans images from. Each must also be allowed by the platform operator; private registries use an operator-managed secret, never a password entered here."
        actions={(
          <>
            <Button size="sm" variant="ghost" onClick={registries.reload}
                    icon={<RefreshCw className={`h-3.5 w-3.5 ${registries.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
            <Button size="sm" variant="secondary" onClick={onOpenImages}>Container images</Button>
            {canManage && <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create" })}
                                  icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>Add registry</Button>}
          </>
        )} />
      <Card className="overflow-hidden">
        <ResourceState state={registries.state} onRetry={registries.reload} isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState title="No registries registered"
                                          action={canManage && <Button size="sm" variant="primary" onClick={() => setEditor({ mode: "create" })}>Add registry</Button>}>
                         {canManage ? "Add the registries your container images come from." : "An organisation admin registers the registries images may be scanned from."}
                       </EmptyState>}>
          {(rows) => <Table rows={rows} rowKey={(r) => r.id} columns={columns} caption="Container registries" />}
        </ResourceState>
      </Card>
      {detail && <RegistryDetailDrawer registry={detail} onClose={() => setDetail(null)} />}
      {editor && <RegistryDrawer editor={editor} onClose={() => setEditor(null)} onSaved={() => { setEditor(null); registries.reload(); }} />}
      <ConfirmDialog open={removing !== null} title={`Remove ${removing?.host ?? "registry"}?`} tone="danger" busy={busy}
                     confirmLabel="Remove" onConfirm={remove} onCancel={() => setRemoving(null)}>
        Images from this registry can no longer be scanned until it is registered again. Past scan results are kept.
      </ConfirmDialog>
    </div>
  );
}

function RegistryDrawer({ editor, onClose, onSaved }: {
  editor: { mode: "create" } | { mode: "edit"; registry: ContainerRegistry }; onClose: () => void; onSaved: () => void;
}) {
  const toast = useToast();
  const editing = editor.mode === "edit" ? editor.registry : null;
  const [values, setValues] = useState<RegistryInput>(editing
    ? { name: editing.name, host: editing.host, auth_mode: editing.auth_mode, credential_ref: editing.credential_ref, is_enabled: editing.is_enabled }
    : EMPTY);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof RegistryInput>(key: K, value: RegistryInput[K]) => setValues((v) => ({ ...v, [key]: value }));

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const found = validateRegistryForm(values, editing !== null);
    setErrors(found);
    if (Object.keys(found).length) return;
    setBusy(true);
    try {
      if (editing) {
        await updateRegistry(editing.id, { name: values.name.trim(), auth_mode: values.auth_mode, is_enabled: values.is_enabled,
                                           credential_ref: values.auth_mode === "anonymous" ? null : values.credential_ref });
      } else {
        await createRegistry(values);
      }
      toast.success(editing ? "Registry updated." : "Registry added.");
      onSaved();
    } catch (error) {
      toast.error(registryErrorMessage(error instanceof Error ? error.message : null,
                                      error instanceof ApiError ? error.message : "The registry could not be saved."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open onClose={onClose} title={editing ? `Edit ${editing.host}` : "Add registry"} closeDisabled={busy}
            description="Only registries the platform operator allows can be added."
            footer={<div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="registry-form" disabled={busy}>{editing ? "Save" : "Add registry"}</Button>
            </div>}>
      <form id="registry-form" onSubmit={submit} className="space-y-4" noValidate>
        <FormField label="Name" required error={errors.name}>
          {(field) => <Input {...field} value={values.name} maxLength={100} onChange={(e) => set("name", e.target.value)} />}
        </FormField>
        <FormField label="Registry host" required error={errors.host} hint={editing ? "The host cannot be changed." : "e.g. ghcr.io, docker.io or registry.example.com:5000"}>
          {(field) => <Input {...field} value={values.host} disabled={editing !== null} onChange={(e) => set("host", e.target.value)} />}
        </FormField>
        <FormField label="Authentication">
          {(field) => <Select {...field} value={values.auth_mode} onChange={(v) => set("auth_mode", v as RegistryAuthMode)}
                              options={[{ value: "anonymous", label: "Anonymous (public images)" }, { value: "secret_ref", label: "Operator-managed secret" }]} />}
        </FormField>
        {values.auth_mode === "secret_ref" && (
          <FormField label="Secret name" required error={errors.credential_ref}
                     hint="The name the operator gave the mounted secret file (e.g. ghcr-acme). Never a password or token.">
            {(field) => <Input {...field} value={values.credential_ref ?? ""} autoComplete="off" spellCheck={false}
                               onChange={(e) => set("credential_ref", e.target.value || null)} />}
          </FormField>
        )}
        <label className="flex items-center gap-2 text-sm text-text-main">
          <input type="checkbox" checked={values.is_enabled} onChange={(e) => set("is_enabled", e.target.checked)} />
          Enabled (images from this registry may be scanned)
        </label>
      </form>
    </Drawer>
  );
}

const DETAIL_STATUS: Record<"ok" | "disabled" | "not_allowed_by_operator", { label: string; tone: string; hint: string }> = {
  ok: { label: "Ready to scan", tone: "text-emerald-300", hint: "Registered, enabled and allowed by the platform operator." },
  disabled: { label: "Disabled", tone: "text-text-muted", hint: "An organisation admin disabled this registry; its images are not pulled." },
  not_allowed_by_operator: { label: "Not on operator allowlist", tone: "text-amber-300",
                             hint: "The platform operator has not allowed this host; scans are refused until it is added." },
};

function JobLine({ job }: { job: RegistryActivityJob }) {
  const hint = pullErrorHint(job.error_message);
  return (
    <div className="space-y-0.5 text-xs">
      <p className="font-mono text-text-main break-all">{job.image_reference}</p>
      <p className="text-text-muted">
        {job.status}{job.outcome ? ` (${job.outcome})` : ""} · {formatDateTime(job.finished_at ?? job.created_at)}
      </p>
      {job.error_message && <p className="text-critical-fg wrap-break-word">{job.error_message}</p>}
      {hint && <p className="text-text-muted">{hint}</p>}
    </div>
  );
}

/** 2026-12-10: one registry's ownership, effective status and derived activity. Shows no credential material. */
function RegistryDetailDrawer({ registry, onClose }: { registry: ContainerRegistry; onClose: () => void }) {
  const detail = useResource(`container-registry-${registry.id}`, (signal) => getRegistry(registry.id, signal));
  return (
    <Drawer open onClose={onClose} title={`Registry ${registry.host}`} description={registry.name}>
      <ResourceState state={detail.state} onRetry={detail.reload}>
        {(d) => {
          const st = DETAIL_STATUS[d.status];
          return (
            <dl className="grid grid-cols-[minmax(0,10rem)_1fr] gap-x-4 gap-y-3 text-sm" aria-label="Registry details">
              <dt className="text-text-muted">Status</dt>
              <dd><span className={st.tone}>{st.label}</span><p className="text-xs text-text-muted">{st.hint}</p></dd>
              <dt className="text-text-muted">Host</dt><dd className="font-mono">{d.host}</dd>
              <dt className="text-text-muted">Authentication</dt>
              <dd>{d.auth_mode === "anonymous" ? "Anonymous (public images)" : (
                <>Operator-managed secret <span className="font-mono text-xs">{d.credential_ref}</span>
                  <p className="text-xs text-text-muted">The secret file lives on the scanner worker; whether it exists and is valid is checked only at pull time.</p></>)}
              </dd>
              <dt className="text-text-muted">Owner</dt><dd>Your organisation <span className="font-mono text-xs text-text-muted">({d.organization_id})</span></dd>
              <dt className="text-text-muted">Images</dt><dd>{d.image_count} image asset{d.image_count === 1 ? "" : "s"} reference this host</dd>
              <dt className="text-text-muted">Successful scans</dt><dd>{d.successful_scan_count}</dd>
              <dt className="text-text-muted">Last successful access</dt>
              <dd>{d.last_successful_access_at ? formatDateTime(d.last_successful_access_at) : "Never (no image from this host has been pulled)"}</dd>
              <dt className="text-text-muted">Latest scan job</dt><dd>{d.latest_job ? <JobLine job={d.latest_job} /> : "None"}</dd>
              <dt className="text-text-muted">Latest error</dt><dd>{d.latest_failure ? <JobLine job={d.latest_failure} /> : "None"}</dd>
              <dt className="text-text-muted">Added</dt><dd>{formatDateTime(d.created_at)}</dd>
              <dt className="text-text-muted">Updated</dt><dd>{formatDateTime(d.updated_at)}</dd>
            </dl>
          );
        }}
      </ResourceState>
    </Drawer>
  );
}
