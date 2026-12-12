/**
 * Invitation table, action confirmation and development-link notice
 * (2026-11-25), shared by Team Members (Organisation Admin) and
 * Platform → Organisations (Super Admin). The flow lives in
 * hooks/useInvitationActions.ts; gating and wording in utils/invitations.ts.
 */
import { Ban, Clock, RotateCw, X } from "lucide-react";
import type { Invitation } from "../../services/organization";
import type { DevInviteLink, InvitationAction, InvitationActionsState } from "../../hooks/useInvitationActions";
import { formatDateTime } from "../../utils/findings";
import { expiryText, invitationActions, invitationStatusDisplay, type InvitationScope } from "../../utils/invitations";
import { roleLabel } from "../../utils/roles";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Table, type Column } from "../ui/Table";
import { DevLinkBox, Pill } from "./AdminUi";

type Row = Invitation & { organization_name?: string; organization_slug?: string; invited_by_email?: string | null };

export function InvitationStatusPill({ status }: { status: string }) {
  const d = invitationStatusDisplay(status);
  return (
    <Pill tone={d.tone}>
      {d.expired && <Clock className="mr-1 h-3 w-3" aria-hidden="true" />}{d.label}
    </Pill>
  );
}

interface TableProps<I extends Row> {
  rows: readonly I[];
  caption: string;
  scope: InvitationScope;
  currentRole: string | null | undefined;
  busy: boolean;
  /** Platform view: organisation and "invited by" columns instead of the role. */
  showOrganization?: boolean;
  onAction: (invitation: I, action: InvitationAction) => void;
}

export function InvitationsTable<I extends Row>({ rows, caption, scope, currentRole, busy, showOrganization = false, onAction }: TableProps<I>) {
  const columns: Column<I>[] = [
    { key: "email", header: "Recipient", render: (r) => <span className="break-all text-text-main">{r.email}</span> },
    ...(showOrganization
      ? [{ key: "organization", header: "Organisation", render: (r: I) => (
          <span className="block min-w-0">
            <span className="block truncate text-text-main">{r.organization_name ?? "—"}</span>
            {r.organization_slug && <span className="block truncate font-mono text-[11px] text-text-dim">{r.organization_slug}</span>}
          </span>
        ) } satisfies Column<I>]
      : [{ key: "role", header: "Role", render: (r: I) => roleLabel(r.role) } satisfies Column<I>]),
    { key: "status", header: "Status", render: (r) => <InvitationStatusPill status={r.status} /> },
    { key: "created", header: "Sent", hideBelow: "md", render: (r) => formatDateTime(r.created_at) },
    { key: "expires", header: "Expires", hideBelow: "md", render: (r) => {
      const relative = expiryText(r);
      return (
        <span className="block">
          <span className="block">{formatDateTime(r.expires_at)}</span>
          {relative && <span className={`block text-[11px] ${r.status === "expired" ? "text-warning-fg" : "text-text-dim"}`}>{relative}</span>}
        </span>
      );
    } },
    ...(showOrganization
      ? [{ key: "invited_by", header: "Invited by", hideBelow: "lg", render: (r: I) => <span className="break-all">{r.invited_by_email ?? "—"}</span> } satisfies Column<I>]
      : []),
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => {
      const a = invitationActions(r, currentRole, scope);
      if (!a.resend && !a.revoke) {
        return a.resendBlockedReason ? <span className="inline-block max-w-[14rem] text-right text-[11px] text-text-dim">{a.resendBlockedReason}</span> : null;
      }
      return (
        <div className="flex flex-wrap justify-end gap-1">
          {a.resend && (
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => onAction(r, "resend")} aria-label={`Resend invitation to ${r.email}`}
                    icon={<RotateCw className="h-3.5 w-3.5" aria-hidden="true" />}>Resend</Button>
          )}
          {a.revoke && (
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => onAction(r, "revoke")} aria-label={`Revoke invitation to ${r.email}`}
                    icon={<Ban className="h-3.5 w-3.5" aria-hidden="true" />}>Revoke</Button>
          )}
        </div>
      );
    } },
  ];
  return <Table rows={rows} rowKey={(r) => r.id} caption={caption} columns={columns} />;
}

/** The confirmation for the pending resend or revoke. */
export function InvitationActionDialog({ actions }:
  { actions: Pick<InvitationActionsState, "confirmation" | "pending" | "busy" | "cancel" | "confirm"> }) {
  const c = actions.confirmation;
  return (
    <ConfirmDialog open={actions.pending !== null} busy={actions.busy} onCancel={actions.cancel} onConfirm={actions.confirm}
                   tone={c?.tone ?? "default"} title={c?.title ?? ""} confirmLabel={c?.confirmLabel ?? "Confirm"}>
      {c?.body}
    </ConfirmDialog>
  );
}

/** The development-only link a resend returned (no mail server configured), until dismissed. */
export function InvitationDevLink({ link, onDismiss }: { link: DevInviteLink | null; onDismiss: () => void }) {
  if (!link) return null;
  return (
    <div className="space-y-2 px-5 pb-3">
      <DevLinkBox title="Development only — copy and send manually" url={link.url}
                  note={`No e-mail was sent: e-mail delivery is not configured, so the backend returned the new invitation link for ${link.email} as a development/testing link. Send it over a trusted channel; it works once and the previous link no longer works.`} />
      <div className="flex justify-end">
        <Button size="sm" variant="ghost" onClick={onDismiss} icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}>Dismiss link</Button>
      </div>
    </div>
  );
}
