/**
 * Organisation Profile (Organisation Admin): the own organisation's record
 * from GET /organization, editable name and contact e-mail (PATCH).
 */
import { Pencil } from "lucide-react";
import { useState, type FormEvent } from "react";
import { DetailRow, PageHeader, Pill } from "../components/admin/AdminUi";
import { Button } from "../components/ui/Button";
import { Card, CardHeader } from "../components/ui/Card";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input } from "../components/ui/FormField";
import { ResourceState } from "../components/ui/States";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError, type FieldErrors } from "../services/api";
import { getOrganization, updateOrganization, type Organization } from "../services/organization";
import { formatDateTime } from "../utils/findings";
import { adminErrorMessage, emailError } from "../utils/organization";

export function OrganizationProfilePage() {
  const org = useResource("organization", (signal) => getOrganization(signal));
  const [editing, setEditing] = useState(false);

  return (
    <div className="space-y-4">
      <PageHeader title="Organisation Profile" description="Your organisation's details as recorded on the platform."
                  action={org.data && <Button size="sm" onClick={() => setEditing(true)} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>} />
      <Card className="max-w-2xl">
        <CardHeader title="Details" />
        <div className="px-5 py-3">
          <ResourceState state={org.state} onRetry={org.reload}>
            {(o) => (
              <dl>
                <DetailRow label="Name">{o.name}</DetailRow>
                <DetailRow label="Slug"><span className="font-mono">{o.slug}</span></DetailRow>
                <DetailRow label="Status"><Pill tone={o.status === "active" ? "success" : "warning"}>{o.status === "active" ? "Active" : "Suspended"}</Pill></DetailRow>
                <DetailRow label="Contact e-mail">{o.contact_email ?? "—"}</DetailRow>
                <DetailRow label="Created">{formatDateTime(o.created_at)}</DetailRow>
                <DetailRow label="Last updated">{formatDateTime(o.updated_at)}</DetailRow>
              </dl>
            )}
          </ResourceState>
          <p className="mt-3 text-[11px] text-text-dim">The slug and status are managed by the platform operator.</p>
        </div>
      </Card>
      {org.data && (
        <EditOrganizationDrawer open={editing} org={org.data} onClose={() => setEditing(false)}
                                onSaved={(updated) => { org.setData(updated); setEditing(false); }} />
      )}
    </div>
  );
}

function EditOrganizationDrawer({ open, org, onClose, onSaved }:
  { open: boolean; org: Organization; onClose: () => void; onSaved: (o: Organization) => void }) {
  const toast = useToast();
  const [name, setName] = useState(org.name);
  const [contact, setContact] = useState(org.contact_email ?? "");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [busy, setBusy] = useState(false);
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) { setName(org.name); setContact(org.contact_email ?? ""); setErrors({}); }
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const next: FieldErrors = {};
    if (!name.trim()) next.name = "Enter the organisation name.";
    else if (name.trim().length > 200) next.name = "Use at most 200 characters.";
    if (contact.trim()) {
      const problem = emailError(contact);
      if (problem) next.contact_email = problem;
    }
    setErrors(next);
    if (Object.keys(next).length) return;
    setBusy(true);
    try {
      const updated = await updateOrganization({ name: name.trim(), contact_email: contact.trim() || null });
      toast.success("Organisation updated");
      onSaved(updated);
    } catch (err) {
      if (err instanceof ApiError && err.isValidation) setErrors(err.fieldErrors);
      else toast.error("Not saved", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open={open} onClose={onClose} closeDisabled={busy} title="Edit organisation" description="Name and contact e-mail"
            footer={<>
              <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="org-profile-form" disabled={busy}>{busy ? "Saving…" : "Save"}</Button>
            </>}>
      <form id="org-profile-form" onSubmit={submit} className="space-y-4" noValidate>
        <FormField label="Name" required error={errors.name}>
          {(field) => <Input {...field} value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />}
        </FormField>
        <FormField label="Contact e-mail" error={errors.contact_email} hint="Leave empty to remove it.">
          {(field) => <Input {...field} type="email" value={contact} maxLength={255} onChange={(e) => setContact(e.target.value)} />}
        </FormField>
      </form>
    </Drawer>
  );
}
