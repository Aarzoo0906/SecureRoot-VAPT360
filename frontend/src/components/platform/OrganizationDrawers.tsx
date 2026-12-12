/**
 * Super Admin organisation drawers (2026-11-26):
 *
 *   CreateOrganizationDrawer  two steps: organisation details, then "Invite
 *                             first Organisation Admin" (or "Skip for now")
 *   InviteAdminDrawer         invite an Organisation Admin to an existing organisation
 *   OrganizationDetailDrawer  details, status, counts, users, pending
 *                             invitations (resend/revoke) and the platform
 *                             audit events that name this organisation
 *
 * Validation and wording live in utils/platformOrganizations.ts (unit-tested).
 * An invitation result never claims an e-mail was sent when `emailed` is false.
 * Counts only: no tenant findings, assets or reports are shown.
 */
import { Check, Copy, MailPlus, Pencil, Power, UserPlus, Users } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { useInvitationActions } from "../../hooks/useInvitationActions";
import { useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import type { FieldErrors } from "../../services/api";
import type { InvitationCreated, Organization } from "../../services/organization";
import {
  createPlatformOrganization, inviteOrganizationAdmin, listPlatformAuditEvents, listPlatformInvitations, listPlatformOrganizationUsers,
  MAX_PLATFORM_AUDIT_PAGE, resendPlatformInvitation, revokePlatformInvitation, type PlatformInvitation, type PlatformOrganization,
} from "../../services/platform";
import { formatDateTime } from "../../utils/findings";
import { mergeInvitation } from "../../utils/invitations";
import { adminErrorMessage } from "../../utils/organization";
import { eventTypeLabel, outcomeTone, relativeTime } from "../../utils/platformOverview";
import {
  FULL_NAME_MAX, inviteErrorFields, inviteResultView, NAME_MAX, organizationActivity, organizationCreateBody,
  organizationCreateFieldErrors, organizationStatusLabel, SLUG_MAX, sortOrgInvitations, suggestSlug, validateInviteDraft,
  validateOrganizationDraft, type InviteDraft, type OrganizationDraft,
} from "../../utils/platformOrganizations";
import { roleLabel } from "../../utils/roles";
import { DetailRow, Pill } from "../admin/AdminUi";
import { InvitationActionDialog, InvitationDevLink, InvitationsTable } from "../admin/InvitationsTable";
import { UserStatusPill } from "../admin/PlatformUsers";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FormField, Input } from "../ui/FormField";
import { EmptyState, ResourceState } from "../ui/States";
import { Table } from "../ui/Table";

// ---------------------------------------------------------------- invitation form + result

const EMPTY_INVITE: InviteDraft = { email: "", fullName: "" };

function InviteFields({ id, draft, errors, onChange, onSubmit }:
  { id: string; draft: InviteDraft; errors: FieldErrors; onChange: (d: InviteDraft) => void; onSubmit: (e: FormEvent) => void }) {
  return (
    <form id={id} onSubmit={onSubmit} className="space-y-4" noValidate>
      <FormField label="Administrator name" error={errors.full_name} hint="Optional. Shown on the invitation.">
        {(field) => <Input {...field} autoComplete="off" value={draft.fullName} maxLength={FULL_NAME_MAX}
                           onChange={(e) => onChange({ ...draft, fullName: e.target.value })} />}
      </FormField>
      <FormField label="E-mail" required error={errors.email} hint="This person becomes the organisation's Organisation Admin.">
        {(field) => <Input {...field} type="email" autoComplete="off" value={draft.email} maxLength={255}
                           onChange={(e) => onChange({ ...draft, email: e.target.value })} />}
      </FormField>
    </form>
  );
}

function CopyLink({ url }: { url: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="mt-2 flex items-start gap-2">
      <code className="min-w-0 flex-1 break-all rounded border border-border-strong bg-surface-card px-2 py-1 font-mono text-[11px] text-text-main">{url}</code>
      <Button size="sm" variant="secondary" onClick={copy} aria-label="Copy invitation link"
              icon={copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}>
        {copied ? "Copied" : "Copy"}
      </Button>
    </div>
  );
}

/** The outcome of an invitation: e-mailed, or (honestly) not e-mailed with the dev/testing link. */
function InviteResultPanel({ result, orgName }: { result: InvitationCreated; orgName: string }) {
  const view = inviteResultView(result);
  return (
    <div className="space-y-3 text-xs">
      <p className="text-text-main">
        Invitation created for <strong>{result.invitation.email}</strong> as {roleLabel(result.invitation.role)} of {orgName}.
      </p>
      {view.emailed ? (
        <p role="status" className="rounded-lg border border-success/40 bg-success/10 p-3 text-success-fg">{view.message}</p>
      ) : (
        <div role="note" className="rounded-lg border border-warning/40 bg-warning/10 p-3">
          <p className="font-medium text-warning-fg">{view.message}</p>
          {view.devUrl && (
            <>
              <CopyLink url={view.devUrl} />
              <p className="mt-2 text-warning-fg/80">Share it over a trusted channel. It works once and expires with the invitation.</p>
            </>
          )}
        </div>
      )}
      <p className="text-text-dim">Expires {formatDateTime(result.invitation.expires_at)}.</p>
    </div>
  );
}

/** Invitation submit logic shared by the create flow (step 2) and the invite drawer. */
function useInviteSubmit(onCreated: () => void) {
  const toast = useToast();
  const [draft, setDraft] = useState<InviteDraft>(EMPTY_INVITE);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<InvitationCreated | null>(null);

  const reset = () => { setDraft(EMPTY_INVITE); setErrors({}); setResult(null); };

  const submit = async (orgId: string) => {
    const next = validateInviteDraft(draft);
    setErrors(next);
    if (Object.keys(next).length) return;
    setBusy(true);
    try {
      const created = await inviteOrganizationAdmin(orgId, draft.email.trim(), draft.fullName);
      setResult(created);
      onCreated();
      const view = inviteResultView(created);
      toast[view.toast.kind](view.toast.title, view.toast.detail);
    } catch (err) {
      const { fields, message } = inviteErrorFields(err);
      setErrors(fields);
      if (message) toast.error("Invitation not created", message);
    } finally {
      setBusy(false);
    }
  };

  return { draft, setDraft, errors, busy, result, reset, submit };
}

// ---------------------------------------------------------------- create organisation (two steps)

const EMPTY_ORG: OrganizationDraft = { name: "", slug: "", contactEmail: "" };

interface CreateProps {
  open: boolean;
  existing: readonly { name: string; slug: string }[];
  onClose: () => void;
  /** Called as soon as the organisation exists (and again after an invitation), so lists refresh. */
  onCreated: (org: Organization) => void;
  onInvited: () => void;
  onOpenOrganization: (id: string) => void;
}

export function CreateOrganizationDrawer({ open, existing, onClose, onCreated, onInvited, onOpenOrganization }: CreateProps) {
  const toast = useToast();
  const [draft, setDraft] = useState<OrganizationDraft>(EMPTY_ORG);
  const [slugTouched, setSlugTouched] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<Organization | null>(null);
  const [skipped, setSkipped] = useState(false);
  const invite = useInviteSubmit(onInvited);
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) {
      setDraft(EMPTY_ORG); setSlugTouched(false); setErrors({}); setCreated(null); setSkipped(false); invite.reset();
    }
  }

  const step = created === null ? 1 : 2;
  const finished = created !== null && (skipped || invite.result !== null);

  const submitDetails = async (event: FormEvent) => {
    event.preventDefault();
    const next = validateOrganizationDraft(draft, existing);
    setErrors(next);
    if (Object.keys(next).length) return;
    setBusy(true);
    try {
      const org = await createPlatformOrganization(organizationCreateBody(draft));
      setCreated(org);
      onCreated(org);
      toast.success("Organisation created", org.name);
    } catch (err) {
      const fields = organizationCreateFieldErrors(err);
      if (fields) setErrors(fields);
      else toast.error("Organisation not created", adminErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const submitInvite = (event: FormEvent) => {
    event.preventDefault();
    if (created) void invite.submit(created.id);
  };

  const working = busy || invite.busy;
  const footer = finished ? (
    <>
      {created && <Button variant="ghost" onClick={() => { onClose(); onOpenOrganization(created.id); }}>Open organisation</Button>}
      <Button variant="primary" onClick={onClose}>Done</Button>
    </>
  ) : step === 1 ? (
    <>
      <Button variant="ghost" onClick={onClose} disabled={working}>Cancel</Button>
      <Button variant="primary" type="submit" form="create-org-form" disabled={working}>{busy ? "Creating…" : "Create and continue"}</Button>
    </>
  ) : (
    <>
      <Button variant="ghost" onClick={() => setSkipped(true)} disabled={working}>Skip for now</Button>
      <Button variant="primary" type="submit" form="create-org-invite-form" disabled={working}>{invite.busy ? "Sending…" : "Send invitation"}</Button>
    </>
  );

  return (
    <Drawer open={open} onClose={onClose} closeDisabled={working}
            title={step === 1 ? "Create Organisation" : "Invite first Organisation Admin"}
            description={step === 1 ? "Step 1 of 2: organisation details" : `Step 2 of 2: ${created?.name ?? ""}`}
            footer={footer}>
      <ol className="mb-4 flex gap-2 text-[11px]" aria-label="Progress">
        <li className={`flex-1 rounded border px-2 py-1 ${step === 1 ? "border-primary/60 text-text-main" : "border-border text-text-dim"}`}
            aria-current={step === 1 ? "step" : undefined}>1. Organisation details{step === 2 ? " ✓" : ""}</li>
        <li className={`flex-1 rounded border px-2 py-1 ${step === 2 ? "border-primary/60 text-text-main" : "border-border text-text-dim"}`}
            aria-current={step === 2 ? "step" : undefined}>2. Invite Organisation Admin</li>
      </ol>
      {step === 1 ? (
        <form id="create-org-form" onSubmit={submitDetails} className="space-y-4" noValidate>
          <FormField label="Organisation name" required error={errors.name}>
            {(field) => <Input {...field} value={draft.name} maxLength={NAME_MAX}
                               onChange={(e) => setDraft({ ...draft, name: e.target.value, slug: slugTouched ? draft.slug : suggestSlug(e.target.value) })} />}
          </FormField>
          <FormField label="Identifier (slug)" required error={errors.slug}
                     hint="Suggested from the name. 1-63 lowercase letters, digits or hyphens; no hyphen at the start or end. Cannot be changed later.">
            {(field) => <Input {...field} value={draft.slug} maxLength={SLUG_MAX} className="font-mono" autoComplete="off" spellCheck={false}
                               onChange={(e) => { setDraft({ ...draft, slug: e.target.value.toLowerCase() }); setSlugTouched(true); }} />}
          </FormField>
          <FormField label="Contact e-mail" error={errors.contact_email} hint="Optional.">
            {(field) => <Input {...field} type="email" value={draft.contactEmail} maxLength={255}
                               onChange={(e) => setDraft({ ...draft, contactEmail: e.target.value })} />}
          </FormField>
        </form>
      ) : invite.result && created ? (
        <InviteResultPanel result={invite.result} orgName={created.name} />
      ) : skipped ? (
        <div className="space-y-2 text-xs text-text-muted">
          <p className="text-text-main"><strong>{created?.name}</strong> was created without an Organisation Admin.</p>
          <p>Invite one later from the organisation's detail panel or with "Invite admin" in the list. Until then nobody can sign in to it.</p>
        </div>
      ) : (
        <div className="space-y-4">
          <p role="status" className="rounded-lg border border-success/40 bg-success/10 p-3 text-xs text-success-fg">
            {created?.name} was created. Invite its first Organisation Admin now, or skip and do it later.
          </p>
          <InviteFields id="create-org-invite-form" draft={invite.draft} errors={invite.errors} onChange={invite.setDraft} onSubmit={submitInvite} />
        </div>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- invite an Organisation Admin

export function InviteAdminDrawer({ org, onClose, onCreated }: { org: Pick<PlatformOrganization, "id" | "name" | "status"> | null; onClose: () => void; onCreated: () => void }) {
  const invite = useInviteSubmit(onCreated);
  const [prevId, setPrevId] = useState<string | null>(null);
  if ((org?.id ?? null) !== prevId) {
    setPrevId(org?.id ?? null);
    invite.reset();
  }
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (org) void invite.submit(org.id);
  };
  return (
    <Drawer open={org !== null} onClose={onClose} closeDisabled={invite.busy} title="Invite Organisation Admin" description={org?.name}
            footer={invite.result ? <Button variant="primary" onClick={onClose}>Done</Button> : <>
              <Button variant="ghost" onClick={onClose} disabled={invite.busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="invite-admin-form" disabled={invite.busy}>{invite.busy ? "Sending…" : "Send invitation"}</Button>
            </>}>
      {invite.result && org ? <InviteResultPanel result={invite.result} orgName={org.name} /> : (
        <div className="space-y-4">
          {org?.status === "suspended" && (
            <p role="note" className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs text-warning-fg">
              This organisation is suspended; the server will refuse the invitation until it is activated.
            </p>
          )}
          <InviteFields id="invite-admin-form" draft={invite.draft} errors={invite.errors} onChange={invite.setDraft} onSubmit={submit} />
        </div>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- organisation detail

interface DetailProps {
  org: PlatformOrganization | null;
  /** Bumped by the page after an invitation is created elsewhere, so the list refreshes. */
  invitationsVersion: number;
  onClose: () => void;
  onEdit: (org: PlatformOrganization) => void;
  onStatus: (org: PlatformOrganization) => void;
  onInvite: (org: PlatformOrganization) => void;
  onInvitationsChanged: () => void;
}

function Section({ title, description, children }: { title: string; description?: string; children: ReactNode }) {
  return (
    <section className="space-y-2">
      <div>
        <h3 className="text-xs font-semibold text-text-main">{title}</h3>
        {description && <p className="text-[11px] text-text-dim">{description}</p>}
      </div>
      {children}
    </section>
  );
}

export function OrganizationDetailDrawer({ org, invitationsVersion, onClose, onEdit, onStatus, onInvite, onInvitationsChanged }: DetailProps) {
  const id = org?.id ?? "";
  const enabled = org !== null;
  const users = useResource(`platform-org-detail-users:${id}`, (signal) => listPlatformOrganizationUsers(id, signal), { enabled, keepPreviousOnReload: true });
  const invitations = useResource(`platform-org-detail-invitations:${id}:${invitationsVersion}`,
    (signal) => listPlatformInvitations({ organization_id: id }, signal), { enabled, keepPreviousOnReload: true });
  const audit = useResource(`platform-org-detail-audit:${id}`,
    (signal) => listPlatformAuditEvents({ limit: MAX_PLATFORM_AUDIT_PAGE }, signal), { enabled, keepPreviousOnReload: true });
  const actions = useInvitationActions<PlatformInvitation>({
    scope: "platform", resend: resendPlatformInvitation, revoke: revokePlatformInvitation,
    onUpdated: (updated) => invitations.setData((rows) => mergeInvitation(rows, updated)),
    onRefresh: () => { invitations.reload(); onInvitationsChanged(); },
  });
  const now = new Date();

  return (
    <>
      <Drawer open={org !== null} onClose={onClose} size="lg" title={org?.name ?? "Organisation"}
              description={org ? `Identifier ${org.slug}` : undefined}>
        {org && (
          <div className="space-y-6">
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="primary" onClick={() => onInvite(org)} icon={<UserPlus className="h-3.5 w-3.5" aria-hidden="true" />}>
                Invite Organisation Admin
              </Button>
              <Button size="sm" variant="secondary" onClick={() => onEdit(org)} icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}>Edit</Button>
              <Button size="sm" variant="ghost" onClick={() => onStatus(org)} icon={<Power className="h-3.5 w-3.5" aria-hidden="true" />}>
                {org.status === "active" ? "Suspend" : "Activate"}
              </Button>
            </div>

            <Section title="Details">
              <dl className="rounded-lg border border-border px-3">
                <DetailRow label="Name">{org.name}</DetailRow>
                <DetailRow label="Identifier"><span className="font-mono">{org.slug}</span></DetailRow>
                <DetailRow label="Contact e-mail">{org.contact_email ?? "—"}</DetailRow>
                <DetailRow label="Status">
                  <Pill tone={org.status === "active" ? "success" : "warning"}>{organizationStatusLabel(org.status)}</Pill>
                </DetailRow>
                <DetailRow label="Created">{formatDateTime(org.created_at)}</DetailRow>
                <DetailRow label="Updated">{formatDateTime(org.updated_at)}</DetailRow>
              </dl>
              {org.status === "suspended" && (
                <p role="note" className="text-[11px] text-warning-fg">Suspended: its users cannot sign in. Activate it to restore access; its data has been kept.</p>
              )}
            </Section>

            <Section title="Counts" description="Totals only; the records themselves stay private to the organisation.">
              <dl className="grid grid-cols-3 gap-2 text-xs">
                {[
                  ["Users", org.stats.users], ["Active users", org.stats.active_users], ["Clients", org.stats.clients],
                  ["Projects", org.stats.projects], ["Scan jobs", org.stats.scan_jobs], ["Open findings", org.stats.open_findings],
                ].map(([label, value]) => (
                  <div key={label} className="rounded-lg border border-border px-3 py-2">
                    <dt className="text-[11px] text-text-dim">{label}</dt>
                    <dd className="text-sm font-semibold tabular-nums text-text-main">{value}</dd>
                  </div>
                ))}
              </dl>
            </Section>

            <Section title="Users" description="Accounts only. Analysts and Viewers are managed by the Organisation Admin.">
              <div className="rounded-lg border border-border">
                <ResourceState state={users.state} onRetry={users.reload} compact isEmpty={(rows) => rows.length === 0}
                               empty={<EmptyState compact icon={<Users className="h-5 w-5" aria-hidden="true" />}>No users yet. Invite the Organisation Admin.</EmptyState>}>
                  {(rows) => (
                    <Table dense rows={rows} rowKey={(u) => u.id} caption={`Accounts of ${org.name}`} columns={[
                      { key: "name", header: "User", render: (u) => (
                        <span className="block min-w-0">
                          <span className="block truncate text-text-main">{u.full_name || "—"}</span>
                          <span className="block truncate text-[11px] text-text-dim">{u.email}</span>
                        </span>
                      ) },
                      { key: "role", header: "Role", render: (u) => roleLabel(u.role) },
                      { key: "status", header: "Status", render: (u) => <UserStatusPill active={u.is_active} /> },
                      { key: "created", header: "Joined", hideBelow: "md", render: (u) => formatDateTime(u.created_at) },
                    ]} />
                  )}
                </ResourceState>
              </div>
            </Section>

            <Section title="Pending invitations" description="Open or expired Organisation Admin invitations. Resend issues a new link; the previous one stops working.">
              <div className="rounded-lg border border-border">
                <InvitationDevLink link={actions.devLink} onDismiss={actions.dismissDevLink} />
                <ResourceState state={invitations.state} onRetry={invitations.reload} compact
                               isEmpty={(rows) => !rows.some((r) => r.status === "open" || r.status === "expired")}
                               empty={<EmptyState compact icon={<MailPlus className="h-5 w-5" aria-hidden="true" />}>No pending invitations.</EmptyState>}>
                  {(rows) => (
                    <InvitationsTable rows={sortOrgInvitations(rows.filter((r) => r.status === "open" || r.status === "expired"))}
                                      caption={`Pending invitations for ${org.name}`} scope="platform"
                                      currentRole={actions.currentRole} busy={actions.busy} onAction={actions.request} />
                  )}
                </ResourceState>
              </div>
            </Section>

            <Section title="Platform activity for this organisation"
                     description="Platform audit events that name this organisation (for example creation, changes and Organisation Admin status changes). Its own audit trail stays private to it.">
              <div className="rounded-lg border border-border">
                <ResourceState state={audit.state} onRetry={audit.reload} compact
                               isEmpty={(rows) => organizationActivity(rows, org.id).length === 0}
                               empty={<EmptyState compact>No platform activity recorded for this organisation in the latest {MAX_PLATFORM_AUDIT_PAGE} platform events.</EmptyState>}>
                  {(rows) => (
                    <ul className="divide-y divide-border">
                      {organizationActivity(rows, org.id).map((e) => (
                        <li key={e.id} className="flex items-start gap-3 px-3 py-2 text-xs">
                          <span className="min-w-0 flex-1">
                            <span className="block text-text-main">{e.detail || eventTypeLabel(e.event_type)}</span>
                            <span className="block text-[11px] text-text-dim">{eventTypeLabel(e.event_type)} · {e.actor_type}</span>
                          </span>
                          <Pill tone={outcomeTone(e.outcome)}>{e.outcome}</Pill>
                          <time dateTime={e.occurred_at} title={formatDateTime(e.occurred_at)} className="shrink-0 text-[11px] text-text-dim">
                            {relativeTime(e.occurred_at, now)}
                          </time>
                        </li>
                      ))}
                    </ul>
                  )}
                </ResourceState>
              </div>
            </Section>
          </div>
        )}
      </Drawer>
      <InvitationActionDialog actions={actions} />
    </>
  );
}
