/**
 * Create / edit a project. Shared by the Projects page and the client detail
 * drawer. On create the client is chosen here (or fixed by the caller); on
 * edit it is shown read-only because the backend does not support moving a
 * project between clients.
 */
import { useEffect, useState, type FormEvent } from "react";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import type { Client } from "../../services/clients";
import {
  PROJECT_PRIORITIES, PROJECT_STATUSES, PROJECT_TYPES, createProject, projectPriorityLabel, projectStatusHint, projectStatusLabel,
  projectTypeLabel, updateProject, type Project, type ProjectPriority, type ProjectType,
} from "../../services/projects";
import {
  EMPTY_PROJECT_FORM, PROJECT_LIMITS, formFromProject, projectErrorMessage, toProjectCreateBody, toProjectUpdateBody,
  validateProjectForm, type ProjectFormErrors, type ProjectFormValues,
} from "../../utils/projects";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Input, Select, Textarea } from "../ui/FormField";

export type ProjectEditor =
  | { mode: "create"; clients: readonly Client[]; clientId?: string }
  | { mode: "edit"; project: Project; clientName: string };

interface Props {
  editor: ProjectEditor;
  onClose: () => void;
  onSaved: (project: Project, created: boolean) => void;
}

export function ProjectFormDrawer({ editor, onClose, onSaved }: Props) {
  const toast = useToast();
  const original = editor.mode === "edit" ? editor.project : null;
  const [clientId, setClientId] = useState(editor.mode === "create" ? (editor.clientId ?? "") : editor.project.client_id);
  const [values, setValues] = useState<ProjectFormValues>(original ? formFromProject(original) : EMPTY_PROJECT_FORM);
  const [errors, setErrors] = useState<ProjectFormErrors>({});
  const [banner, setBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const fixedClient = editor.mode === "create" && editor.clientId !== undefined;
  const set = (key: "name" | "code" | "description" | "start_date" | "end_date") => (e: { target: { value: string } }) => {
    setValues((v) => ({ ...v, [key]: e.target.value }));
    if (errors[key]) setErrors((er) => ({ ...er, [key]: undefined }));
  };

  useEffect(() => {
    const t = setTimeout(() => document.querySelector<HTMLElement>("#project-form select, #project-form input")?.focus(), 50);
    return () => clearTimeout(t);
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const clientErrors = validateProjectForm(values, { requireClient: !original, clientId });
    setErrors(clientErrors);
    setBanner(null);
    if (Object.keys(clientErrors).length) return;
    setBusy(true);
    try {
      if (original) {
        const body = toProjectUpdateBody(original, values);
        if (Object.keys(body).length === 0) { toast.info("No changes to save."); onClose(); return; }
        onSaved(await updateProject(original.id, body), false);
      } else {
        onSaved(await createProject(clientId, toProjectCreateBody(values)), true);
      }
    } catch (error) {
      const action = original ? "update" : "create";
      if (error instanceof ApiError) {
        if (error.isValidation && Object.keys(error.fieldErrors).length) setErrors(error.fieldErrors as ProjectFormErrors);
        else if (error.status === 409) {
          const message = projectErrorMessage(409, error.detail, action);
          setErrors(/end date/i.test(message) ? { end_date: message } : /project code/i.test(message) ? { code: message } : { name: message });
        } else setBanner(projectErrorMessage(error.status, error.detail, action));
      } else setBanner("Unexpected error. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open onClose={onClose} closeDisabled={busy}
            title={original ? `Edit ${original.name}` : "Create project"}
            description={original ? `Client: ${editor.mode === "edit" ? editor.clientName : ""} · only changed fields are sent.` : "A project is one security engagement for one client. Assets, authorizations, scans and findings are all recorded inside it."}
            footer={
              <>
                <Button size="sm" variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
                <Button size="sm" variant="primary" type="submit" form="project-form" disabled={busy}>
                  {busy ? "Saving…" : original ? "Save changes" : "Create project"}
                </Button>
              </>
            }>
      <form id="project-form" onSubmit={submit} noValidate className="space-y-4">
        {banner && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{banner}</p>}
        {editor.mode === "create" && !fixedClient && (
          <FormField label="Client" required error={errors.client_id} hint="Projects cannot be moved to another client later.">
            {(control) => (
              <Select {...control} value={clientId} onChange={(v) => { setClientId(v); setErrors((er) => ({ ...er, client_id: undefined })); }}
                      placeholder="Select a client…" disabled={busy}
                      options={editor.clients.map((c) => ({ value: c.id, label: c.name }))} />
            )}
          </FormField>
        )}
        {editor.mode === "create" && fixedClient && (
          <p className="text-xs text-text-muted">Client: <span className="text-text-main">{editor.clients.find((c) => c.id === clientId)?.name ?? clientId}</span></p>
        )}
        <FormField label="Project name" required error={errors.name} hint="Unique within the client (case-insensitive).">
          {(control) => <Input {...control} value={values.name} onChange={set("name")} maxLength={PROJECT_LIMITS.name} autoComplete="off"
                               placeholder="e.g. Customer portal VAPT – Q4 2026" disabled={busy} />}
        </FormField>
        <FormField label="Project code" error={errors.code}
                   hint="Optional reference used in reports and e-mails. Letters, digits and hyphens; unique across all clients. Saved in capitals.">
          {(control) => <Input {...control} value={values.code} onChange={set("code")} maxLength={PROJECT_LIMITS.code} autoComplete="off"
                               placeholder="e.g. NEXA-VAPT-001" spellCheck={false} disabled={busy} className="font-mono uppercase" />}
        </FormField>
        <FormField label="Project type" error={errors.project_type} hint="The kind of assessment this engagement delivers. Optional.">
          {(control) => (
            <Select<ProjectType> {...control} value={values.project_type} placeholder="Select an assessment type…" disabled={busy}
                                 onChange={(v) => setValues((f) => ({ ...f, project_type: v }))}
                                 options={(original?.project_type && !PROJECT_TYPES.includes(original.project_type) ? [...PROJECT_TYPES, original.project_type] : PROJECT_TYPES).map((t) => ({ value: t, label: projectTypeLabel[t] }))} />
          )}
        </FormField>
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Priority" required error={errors.priority} hint="How urgent this engagement is relative to others.">
            {(control) => (
              <Select<ProjectPriority> {...control} value={values.priority} disabled={busy}
                                       onChange={(v) => { if (v) setValues((f) => ({ ...f, priority: v })); }}
                                       options={PROJECT_PRIORITIES.map((pr) => ({ value: pr, label: projectPriorityLabel[pr] }))} />
            )}
          </FormField>
          <FormField label="Status" required error={errors.status} hint={projectStatusHint[values.status]}>
            {(control) => (
              <Select {...control} value={values.status} onChange={(v) => { if (v) setValues((f) => ({ ...f, status: v })); }} disabled={busy}
                      options={PROJECT_STATUSES.map((s) => ({ value: s, label: projectStatusLabel[s] }))} />
            )}
          </FormField>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Start date" error={errors.start_date}>
            {(control) => <Input {...control} type="date" value={values.start_date} onChange={set("start_date")} disabled={busy} />}
          </FormField>
          <FormField label="End date" error={errors.end_date} hint="On or after the start date.">
            {(control) => <Input {...control} type="date" value={values.end_date} min={values.start_date || undefined} onChange={set("end_date")} disabled={busy} />}
          </FormField>
        </div>
        <FormField label="Description" error={errors.description}>
          {(control) => <Textarea {...control} value={values.description} onChange={set("description")} maxLength={PROJECT_LIMITS.description} rows={4}
                                  placeholder="Objectives, in-scope applications, testing windows, contacts…" disabled={busy} />}
        </FormField>
      </form>
    </Drawer>
  );
}
