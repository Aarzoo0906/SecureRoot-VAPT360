/**
 * Create / edit an authorization record. Validity datetimes are entered in
 * the user's local time and sent as timezone-aware ISO (utils/authorizations.ts).
 * Editing a record that currently has an approval shows the invalidation
 * warning the backend behaviour requires: any PATCH invalidates the current
 * scope approval.
 */
import { AlertTriangle } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import { createAuthorization, updateAuthorization, type Authorization } from "../../services/authorizations";
import {
  AUTHORIZATION_LIMITS, EMPTY_AUTHORIZATION_FORM, authorizationErrorMessage, formFromAuthorization, localTimeZoneName,
  toAuthorizationCreateBody, toAuthorizationUpdateBody, validateAuthorizationForm, type AuthorizationFormErrors, type AuthorizationFormValues,
} from "../../utils/authorizations";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Input, Select } from "../ui/FormField";

export type AuthorizationEditor =
  | { mode: "create"; projectId: string; projectName: string }
  | { mode: "edit"; authorization: Authorization; projectName: string };

interface Props {
  editor: AuthorizationEditor;
  onClose: () => void;
  onSaved: (authorization: Authorization, created: boolean) => void;
}

export function AuthorizationFormDrawer({ editor, onClose, onSaved }: Props) {
  const toast = useToast();
  const original = editor.mode === "edit" ? editor.authorization : null;
  const [values, setValues] = useState<AuthorizationFormValues>(original ? formFromAuthorization(original) : EMPTY_AUTHORIZATION_FORM);
  const [errors, setErrors] = useState<AuthorizationFormErrors>({});
  const [banner, setBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const hasApproval = Boolean(original?.current_approval_id);
  const set = (key: keyof AuthorizationFormValues) => (e: { target: { value: string } }) => {
    setValues((v) => ({ ...v, [key]: e.target.value }));
    if (errors[key]) setErrors((er) => ({ ...er, [key]: undefined }));
  };

  useEffect(() => {
    const t = setTimeout(() => document.querySelector<HTMLElement>("#authorization-form input")?.focus(), 50);
    return () => clearTimeout(t);
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const clientErrors = validateAuthorizationForm(values);
    setErrors(clientErrors);
    setBanner(null);
    if (Object.keys(clientErrors).length) return;
    setBusy(true);
    try {
      if (original) {
        const body = toAuthorizationUpdateBody(original, values);
        if (Object.keys(body).length === 0) { toast.info("No changes to save."); onClose(); return; }
        onSaved(await updateAuthorization(original.id, body), false);
      } else if (editor.mode === "create") {
        onSaved(await createAuthorization(editor.projectId, toAuthorizationCreateBody(values)), true);
      }
    } catch (error) {
      const action = original ? "update" : "create";
      if (error instanceof ApiError) {
        if (error.isValidation && Object.keys(error.fieldErrors).length) setErrors(error.fieldErrors as AuthorizationFormErrors);
        else if (error.status === 409 && /reference/i.test(error.detail ?? "")) setErrors({ reference: authorizationErrorMessage(409, error.detail, action) });
        else setBanner(authorizationErrorMessage(error.status, error.detail, action));
      } else setBanner("Unexpected error. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  const tz = localTimeZoneName();
  return (
    <Drawer open onClose={onClose} closeDisabled={busy}
            title={original ? `Edit ${original.reference}` : "Record authorization"}
            description={`Project: ${editor.projectName}. This records that a written authorization exists; it does not verify the document.`}
            footer={
              <>
                <Button size="sm" variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
                <Button size="sm" variant="primary" type="submit" form="authorization-form" disabled={busy}>
                  {busy ? "Saving…" : original ? (hasApproval ? "Save and invalidate approval" : "Save changes") : "Record authorization"}
                </Button>
              </>
            }>
      <form id="authorization-form" onSubmit={submit} noValidate className="space-y-4">
        {banner && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{banner}</p>}
        {hasApproval && (
          <p role="alert" className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-fg">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Updating this authorization invalidates its current scope approval (revision v{original?.current_approval_version}). The authorization must be
              reviewed and approved again before assets can be considered authorized for scanning.</span>
          </p>
        )}
        <FormField label="Reference" required error={errors.reference} hint="Contract, SOW or ticket id; unique within the project.">
          {(c) => <Input {...c} value={values.reference} onChange={set("reference")} maxLength={AUTHORIZATION_LIMITS.reference} autoComplete="off" disabled={busy} />}
        </FormField>
        <FormField label="Authorized party" required error={errors.authorized_party} hint="The organisation granting permission.">
          {(c) => <Input {...c} value={values.authorized_party} onChange={set("authorized_party")} maxLength={AUTHORIZATION_LIMITS.authorized_party} autoComplete="organization" disabled={busy} />}
        </FormField>
        <FormField label="Authorized by" required error={errors.authorized_by_name} hint="Name of the signatory.">
          {(c) => <Input {...c} value={values.authorized_by_name} onChange={set("authorized_by_name")} maxLength={AUTHORIZATION_LIMITS.authorized_by_name} autoComplete="name" disabled={busy} />}
        </FormField>
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Valid from" required error={errors.valid_from} hint={`Your local time (${tz}); stored with timezone.`}>
            {(c) => <Input {...c} type="datetime-local" value={values.valid_from} onChange={set("valid_from")} disabled={busy} />}
          </FormField>
          <FormField label="Valid until" required error={errors.valid_until} hint="On or after the start.">
            {(c) => <Input {...c} type="datetime-local" value={values.valid_until} min={values.valid_from || undefined} onChange={set("valid_until")} disabled={busy} />}
          </FormField>
        </div>
        <FormField label="Status" error={errors.status} hint="Only an active authorization can have its scope approved. Revocation is a separate action.">
          {(c) => <Select {...c} value={values.status} onChange={(v) => { if (v) setValues((f) => ({ ...f, status: v })); }} disabled={busy}
                          options={[{ value: "draft", label: "Draft" }, { value: "active", label: "Active" }]} />}
        </FormField>
        <FormField label="Document reference" error={errors.document_reference} hint="A label for the document (file name, contract number). Never upload the document here.">
          {(c) => <Input {...c} value={values.document_reference} onChange={set("document_reference")} maxLength={AUTHORIZATION_LIMITS.document_reference} autoComplete="off" disabled={busy} />}
        </FormField>
      </form>
    </Drawer>
  );
}
