/**
 * Register / edit an asset. The form adapts to the asset type: the target
 * field's label, placeholder, hint and validator change, and the per-type
 * attribute fields (API spec URL; mobile platform/file/version) appear.
 * On edit the type is fixed (backend rule). Retired cloud types are never
 * offered; a historical row of one is shown read-only with its label.
 *
 * Registering an asset never approves it for assessment; the form says so.
 */
import { ShieldAlert } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useModules } from "../../hooks/useModules";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import {
  ASSET_CRITICALITIES, ASSET_EXPOSURES, createAsset, isRegistrableAssetType, registrableAssetTypes, updateAsset, type Asset, type AssetCriticality,
  type AssetExposure, type AssetType,
} from "../../services/assets";
import {
  ASSET_LIMITS, EMPTY_ASSET_FORM, assetErrorMessage, assetTypeLabel, attributeFields, formFromAsset, hasErrors, targetSpec,
  toAssetCreateBody, toAssetUpdateBody, validateAssetForm, type AssetFormErrors, type AssetFormValues, CRITICALITY_LABELS, EXPOSURE_LABELS,
} from "../../utils/assets";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Input, Select, Textarea } from "../ui/FormField";

export type AssetEditor =
  | { mode: "create"; projectId: string; projectName: string }
  | { mode: "edit"; asset: Asset; projectName: string };

interface Props {
  editor: AssetEditor;
  onClose: () => void;
  onSaved: (asset: Asset, created: boolean) => void;
}

export function AssetFormDrawer({ editor, onClose, onSaved }: Props) {
  const toast = useToast();
  // Phase 3: "Container image" is offered only while the backend reports the container-scanning module.
  const offered = registrableAssetTypes(useModules().enabled.has("container-scanning"));
  const original = editor.mode === "edit" ? editor.asset : null;
  const [values, setValues] = useState<AssetFormValues>(original ? formFromAsset(original) : EMPTY_ASSET_FORM);
  const [errors, setErrors] = useState<AssetFormErrors>({});
  const [banner, setBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const spec = targetSpec[values.asset_type];
  const attrFields = attributeFields[values.asset_type];

  const setField = (key: "name" | "target" | "description") => (e: { target: { value: string } }) => {
    setValues((v) => ({ ...v, [key]: e.target.value }));
    if (errors[key]) setErrors((er) => ({ ...er, [key]: undefined }));
  };
  const setType = (type: AssetType | "") => {
    if (!type) return;
    // Changing the type resets target and attributes: their meaning changes with it.
    setValues((v) => ({ ...v, asset_type: type, target: "", attributes: {} }));
    setErrors({});
  };
  const setAttribute = (key: string, value: string) => {
    setValues((v) => ({ ...v, attributes: { ...v.attributes, [key]: value } }));
    if (errors.attributes?.[key]) setErrors((er) => ({ ...er, attributes: { ...er.attributes, [key]: "" } }));
  };

  useEffect(() => {
    const t = setTimeout(() => document.querySelector<HTMLElement>("#asset-form input, #asset-form select")?.focus(), 50);
    return () => clearTimeout(t);
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const clientErrors = validateAssetForm(values);
    setErrors(clientErrors);
    setBanner(null);
    if (hasErrors(clientErrors)) return;
    setBusy(true);
    try {
      if (original) {
        const body = toAssetUpdateBody(original, values);
        if (Object.keys(body).length === 0) { toast.info("No changes to save."); onClose(); return; }
        onSaved(await updateAsset(original.id, body), false);
      } else {
        if (editor.mode !== "create") return;
        onSaved(await createAsset(editor.projectId, toAssetCreateBody(values)), true);
      }
    } catch (error) {
      const action = original ? "update" : "create";
      if (error instanceof ApiError) {
        if (error.isValidation && Object.keys(error.fieldErrors).length) {
          // Field-level 422s; per-type rules arrive as a model-level error on "target"/"attributes.<key>"/"" → banner.
          const next: AssetFormErrors = {};
          const attrs: Record<string, string> = {};
          for (const [field, message] of Object.entries(error.fieldErrors)) {
            if (field === "name" || field === "target" || field === "description") next[field] = message;
            else if (field.startsWith("attributes.")) attrs[field.slice("attributes.".length)] = message;
            else if (/attributes\.(\w+)/.test(message)) attrs[/attributes\.(\w+)/.exec(message)![1]] = message;
            else if (/target/.test(message) || field === "") next.target = message;
            else next.target = message; // per-type rule reported at model level
          }
          if (Object.keys(attrs).length) next.attributes = attrs;
          setErrors(next);
          if (!hasErrors(next)) setBanner(error.message);
        } else if (error.status === 422) setBanner(error.message);
        else if (error.status === 409) setErrors({ target: assetErrorMessage(409, error.detail, action) });
        else setBanner(assetErrorMessage(error.status, error.detail, action));
      } else setBanner("Unexpected error. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open onClose={onClose} closeDisabled={busy}
            title={original ? `Edit ${original.name}` : "Register asset"}
            description={`Project: ${editor.projectName}${original ? " · the asset type cannot be changed" : ""}`}
            footer={
              <>
                <Button size="sm" variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
                <Button size="sm" variant="primary" type="submit" form="asset-form" disabled={busy}>
                  {busy ? "Saving…" : original ? "Save changes" : "Register asset"}
                </Button>
              </>
            }>
      <form id="asset-form" onSubmit={submit} noValidate className="space-y-4">
        {banner && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{banner}</p>}
        <p className="flex items-start gap-2 rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-[11px] text-warning-fg">
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Registering an asset records it in the inventory. It does not authorize assessment: a written authorization with this asset in approved scope is required before any scan.
        </p>
        <FormField label="Asset type" required hint={original ? undefined : "Determines what the target must look like."}>
          {(control) => (
            <Select {...control} value={values.asset_type} onChange={setType} disabled={busy || Boolean(original)}
                    options={(original && (!isRegistrableAssetType(original.asset_type) || !offered.includes(original.asset_type)) ? [...offered, original.asset_type] : offered).map((t) => ({ value: t, label: assetTypeLabel[t] }))} />
          )}
        </FormField>
        <FormField label="Asset name" required error={errors.name} hint="How the asset is referred to in reports.">
          {(control) => <Input {...control} value={values.name} onChange={setField("name")} maxLength={ASSET_LIMITS.name} autoComplete="off" disabled={busy} />}
        </FormField>
        {attrFields.filter((f) => f.required).map((f) => (
          <FormField key={f.key} label={f.label} required error={errors.attributes?.[f.key] || undefined}>
            {(control) => (
              <Select {...control} value={values.attributes[f.key] ?? ""} onChange={(v) => setAttribute(f.key, v)} placeholder={`Select ${f.label.toLowerCase()}…`} disabled={busy}
                      options={(f.choices ?? []).map((c) => ({ value: c, label: c.toUpperCase() }))} />
            )}
          </FormField>
        ))}
        <FormField label={spec.label} required error={errors.target} hint={spec.hint}>
          {(control) => <Input {...control} value={values.target} onChange={setField("target")} placeholder={spec.placeholder} maxLength={ASSET_LIMITS.target}
                               autoComplete="off" spellCheck={false} className="font-mono" disabled={busy} />}
        </FormField>
        {attrFields.filter((f) => !f.required).map((f) => (
          <FormField key={f.key} label={f.label} error={errors.attributes?.[f.key] || undefined} hint={f.hint}>
            {(control) => <Input {...control} value={values.attributes[f.key] ?? ""} onChange={(e) => setAttribute(f.key, e.target.value)} placeholder={f.placeholder}
                                 maxLength={500} autoComplete="off" disabled={busy} />}
          </FormField>
        ))}
        <FormField label="Description" error={errors.description}>
          {(control) => <Textarea {...control} value={values.description} onChange={setField("description")} maxLength={ASSET_LIMITS.description} rows={3} disabled={busy} />}
        </FormField>
        <FormField label="Business criticality" hint="Used by the SBOM contextual risk. Leave unknown if not assessed; unknown never lowers a risk.">
          {(control) => <Select {...control} value={values.criticality ?? ""} placeholder="Unknown" disabled={busy}
                                options={ASSET_CRITICALITIES.map((c) => ({ value: c, label: CRITICALITY_LABELS[c] }))}
                                onChange={(v) => setValues((cur) => ({ ...cur, criticality: v as AssetCriticality | "" }))} />}
        </FormField>
        <FormField label="Exposure" hint="How reachable the asset is. Changes are audited.">
          {(control) => <Select {...control} value={values.exposure ?? ""} placeholder="Unknown" disabled={busy}
                                options={ASSET_EXPOSURES.map((e) => ({ value: e, label: EXPOSURE_LABELS[e] }))}
                                onChange={(v) => setValues((cur) => ({ ...cur, exposure: v as AssetExposure | "" }))} />}
        </FormField>
      </form>
    </Drawer>
  );
}
