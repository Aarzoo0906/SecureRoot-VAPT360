/**
 * Container registries of the organisation (Phase 3, module "container-scanning").
 *
 * Every tenant role reads the list; only Organisation Admins add, change or remove a registry (server-enforced).
 * A registry can be scanned only when it is registered here, enabled, AND on the platform operator's allowlist.
 * Private registries name a credential REFERENCE: the operator mounts the secret file into the scanner worker; no
 * password or token is ever entered, stored or shown in VAPT360.
 */
import { Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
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
  createRegistry, deleteRegistry, listRegistries, updateRegistry, type ContainerRegistry, type RegistryAuthMode, type RegistryInput,
} from "../services/container";
import { validateRegistryForm } from "../utils/container";
import { can } from "../utils/permissions";

const EMPTY: RegistryInput = { name: "", host: "", auth_mode: "anonymous", credential_ref: null, is_enabled: true };

export function ContainerRegistriesPage({ onOpenImages }: { onOpenImages: () => void }) {
  const { user } = useAuth();
  const toast = useToast();
  const canManage = can(user?.role, "manageRegistries");
  const registries = useResource("container-registries", (signal) => listRegistries(signal), { keepPreviousOnReload: true });
  const [editor, setEditor] = useState<{ mode: "create" } | { mode: "edit"; registry: ContainerRegistry } | null>(null);
  const [removing, setRemoving] = useState<ContainerRegistry | null>(null);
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
      toast.error(error instanceof ApiError ? error.message : "The registry could not be removed.");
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
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => canManage && (
      <div className="flex justify-end gap-1">
        <Button size="sm" variant="ghost" aria-label={`Edit ${r.host}`} onClick={() => setEditor({ mode: "edit", registry: r })}
                icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>
        <Button size="sm" variant="ghost" aria-label={`Remove ${r.host}`} onClick={() => setRemoving(r)}
                icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}>Remove</Button>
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
      toast.error(error instanceof ApiError ? error.message : "The registry could not be saved.");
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
