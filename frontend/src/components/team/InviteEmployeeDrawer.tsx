/**
 * Invite Employee (2026-11-26): name (optional), e-mail, role and optional
 * project access, then POST /organization/invitations. Analyst is the
 * default role; Organisation Admin needs an extra acknowledgement (sent as
 * `confirm_admin: true`) and never takes project access. After creation the
 * drawer says plainly whether an e-mail was sent; in development without
 * e-mail delivery it shows the link to copy, labelled as such.
 * Rules and wording: utils/teamMembers.ts (unit-tested).
 */
import { useState, type FormEvent } from "react";
import { useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import type { UserRole } from "../../services/auth";
import {
  createInvitation, listOrganizationProjects, type InvitationCreated, type PickerProject, type ProjectAccessRole,
} from "../../services/organization";
import { formatDateTime } from "../../utils/findings";
import { ROLE_LABELS, roleLabel } from "../../utils/roles";
import {
  ACCESS_STARTS_NOTE, accessLevelsFor, ADMIN_ACK, ADMIN_PROJECTS_NOTE, defaultAccessFor, deliveryText, hasErrors, INVITE_ROLE_HINTS,
  PROJECT_ACCESS_LABELS, projectGrants, teamErrorMessage, validateInvite, type InviteFormErrors,
} from "../../utils/teamMembers";
import { DevLinkBox } from "../admin/AdminUi";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Input, Select } from "../ui/FormField";
import { SkeletonRows } from "../ui/Skeleton";
import { EmptyState, ErrorState } from "../ui/States";

// Analyst first: it is the default; Organisation Admin is available but never preselected.
const ROLE_OPTIONS: { value: UserRole; label: string }[] = [
  { value: "analyst", label: ROLE_LABELS.analyst },
  { value: "viewer", label: ROLE_LABELS.viewer },
  { value: "admin", label: ROLE_LABELS.admin },
];

interface Props {
  open: boolean;
  onClose: () => void;
  onCreated: (created: InvitationCreated) => void;
}

export function InviteEmployeeDrawer({ open, onClose, onCreated }: Props) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<UserRole>("analyst");
  const [ack, setAck] = useState(false);
  const [selected, setSelected] = useState<Record<string, ProjectAccessRole>>({});
  const [errors, setErrors] = useState<InviteFormErrors & { form?: string }>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<InvitationCreated | null>(null);
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) { setName(""); setEmail(""); setRole("analyst"); setAck(false); setSelected({}); setErrors({}); setResult(null); }
  }

  const close = () => { if (!busy) { setResult(null); onClose(); } };

  const changeRole = (next: UserRole) => {
    setRole(next);
    setAck(false);
    setErrors((e) => ({ ...e, adminAcknowledged: undefined, form: undefined }));
    // A Viewer can only be given view-only access; keep the ticked projects.
    if (next === "viewer") setSelected((s) => Object.fromEntries(Object.keys(s).map((id) => [id, "viewer" as const])));
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const problems = validateInvite({ name, email, role, adminAcknowledged: ack });
    setErrors(problems);
    if (hasErrors(problems)) return;
    setBusy(true);
    try {
      const created = await createInvitation({
        email: email.trim(), role, full_name: name, project_access: projectGrants(selected, role), confirm_admin: role === "admin" && ack,
      });
      onCreated(created);
      setResult(created);
      if (created.emailed) toast.success("Invitation sent", `An e-mail was sent to ${created.invitation.email}.`);
      else toast.info("Invitation created; no e-mail was sent", created.dev_invite_url ? "Copy the development link and send it manually." : undefined);
    } catch (err) {
      if (err instanceof ApiError && err.isValidation && Object.keys(err.fieldErrors).length > 0) {
        setErrors({ email: err.fieldErrors.email, name: err.fieldErrors.full_name, form: err.detail ?? undefined });
      } else {
        setErrors({ form: teamErrorMessage(err, "The invitation was not sent.") });
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open={open} onClose={close} closeDisabled={busy} size="lg" title="Invite Employee"
            description="They receive a one-time link to create their account in your organisation."
            footer={result ? <Button variant="primary" onClick={close}>Done</Button> : <>
              <Button variant="ghost" onClick={close} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="invite-employee-form" disabled={busy}>{busy ? "Sending…" : "Send invitation"}</Button>
            </>}>
      {result ? <InviteResult result={result} /> : (
        <form id="invite-employee-form" onSubmit={submit} className="space-y-4" noValidate>
          {errors.form && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{errors.form}</p>}
          <FormField label="Employee name" error={errors.name} hint="Optional. They can change it when they accept.">
            {(field) => <Input {...field} autoComplete="off" value={name} maxLength={150} onChange={(e) => setName(e.target.value)} />}
          </FormField>
          <FormField label="E-mail" required error={errors.email}>
            {(field) => <Input {...field} type="email" autoComplete="off" value={email} maxLength={255} onChange={(e) => setEmail(e.target.value)} />}
          </FormField>
          <FormField label="Role" required hint={INVITE_ROLE_HINTS[role]}>
            {(field) => <Select<UserRole> {...field} value={role} options={ROLE_OPTIONS} onChange={(v) => { if (v) changeRole(v); }} />}
          </FormField>
          {role === "admin" && (
            <div className="space-y-1">
              <label className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-fg">
                <input type="checkbox" checked={ack} onChange={(e) => { setAck(e.target.checked); setErrors((x) => ({ ...x, adminAcknowledged: undefined })); }}
                       disabled={busy} className="mt-0.5" aria-invalid={errors.adminAcknowledged ? true : undefined} />
                <span>{ADMIN_ACK}</span>
              </label>
              {errors.adminAcknowledged && <p role="alert" className="text-[11px] text-critical-fg">{errors.adminAcknowledged}</p>}
            </div>
          )}
          <ProjectAccessPicker open={open} role={role} selected={selected} onChange={setSelected} disabled={busy} />
        </form>
      )}
    </Drawer>
  );
}

function InviteResult({ result }: { result: InvitationCreated }) {
  return (
    <div className="space-y-4 text-xs">
      <p className="text-text-main">
        Invitation created for <strong>{result.invitation.email}</strong> as {roleLabel(result.invitation.role)}.
      </p>
      <p className={result.emailed ? "text-text-main" : "font-medium text-warning-fg"}>{deliveryText(result)}</p>
      {!result.emailed && result.dev_invite_url && (
        <DevLinkBox title="Development/testing link — no e-mail was sent" url={result.dev_invite_url}
                    note="E-mail delivery is not configured, so the backend returned the invitation link for testing. Send it to the person over a trusted channel; it works once." />
      )}
      {(result.invitation.project_access?.length ?? 0) > 0 && (
        <div>
          <p className="text-text-dim">Project access (starts when they accept):</p>
          <ul className="mt-1 list-disc pl-5 text-text-main">
            {result.invitation.project_access?.map((p) => <li key={p.project_id}>{p.project_name} — {PROJECT_ACCESS_LABELS[p.role]}</li>)}
          </ul>
        </div>
      )}
      <p className="text-text-dim">Expires {formatDateTime(result.invitation.expires_at)}.</p>
    </div>
  );
}

interface PickerProps {
  open: boolean;
  role: UserRole;
  selected: Readonly<Record<string, ProjectAccessRole>>;
  onChange: (next: Record<string, ProjectAccessRole>) => void;
  disabled: boolean;
}

function ProjectAccessPicker({ open, role, selected, onChange, disabled }: PickerProps) {
  const isAdmin = role === "admin";
  // Loaded only while the drawer is open and a project choice is possible.
  const projects = useResource("invite-projects", (signal) => listOrganizationProjects(signal), { enabled: open && !isAdmin });
  const levels = accessLevelsFor(role);

  if (isAdmin) {
    return (
      <fieldset className="space-y-1">
        <legend className="text-[11px] font-medium text-text-dim">Project access</legend>
        <p role="note" className="rounded-lg border border-border bg-surface-raised/40 px-3 py-2 text-xs text-text-muted">{ADMIN_PROJECTS_NOTE}</p>
      </fieldset>
    );
  }

  const toggle = (id: string, on: boolean) => {
    const next = { ...selected };
    if (on) next[id] = defaultAccessFor(role);
    else delete next[id];
    onChange(next);
  };

  return (
    <fieldset className="space-y-2">
      <legend className="text-[11px] font-medium text-text-dim">Project access <span className="font-normal">(optional)</span></legend>
      <p className="text-[11px] text-text-dim">{ACCESS_STARTS_NOTE}</p>
      <div className="max-h-72 overflow-y-auto rounded-lg border border-border">
        {projects.state.kind === "loading" && <SkeletonRows rows={3} label="Loading projects" className="px-3" />}
        {projects.state.kind === "error" && (
          <ErrorState compact title="Projects could not be loaded" message={projects.state.message} onRetry={projects.reload} />
        )}
        {projects.state.kind === "ready" && (projects.state.data.length === 0 ? (
          <EmptyState compact title="No projects yet. You can give project access later." />
        ) : (
          <ul className="divide-y divide-border" aria-label="Projects">
            {sortPickerProjects(projects.state.data).map((p) => {
              const checked = p.id in selected;
              return (
                <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                  <label className="flex min-w-0 items-start gap-2 text-text-main">
                    <input type="checkbox" checked={checked} disabled={disabled} className="mt-0.5"
                           onChange={(e) => toggle(p.id, e.target.checked)} />
                    <span className="min-w-0">
                      <span className="block truncate">{p.name}{p.code && <span className="ml-1 font-mono text-[11px] text-text-dim">{p.code}</span>}</span>
                      <span className="block truncate text-[11px] text-text-dim">{p.client_name}</span>
                    </span>
                  </label>
                  {checked && (
                    <Select<ProjectAccessRole> aria-label={`Access to ${p.name}`} value={selected[p.id]} disabled={disabled || levels.length < 2}
                                               className="w-auto min-w-[8rem]"
                                               options={levels.map((value) => ({ value, label: PROJECT_ACCESS_LABELS[value] }))}
                                               onChange={(v) => { if (v) onChange({ ...selected, [p.id]: v }); }} />
                  )}
                </li>
              );
            })}
          </ul>
        ))}
      </div>
    </fieldset>
  );
}

const sortPickerProjects = (rows: readonly PickerProject[]): PickerProject[] =>
  [...rows].sort((a, b) => a.client_name.localeCompare(b.client_name, undefined, { sensitivity: "base" })
    || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
