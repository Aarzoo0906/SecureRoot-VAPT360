/**
 * Team Members list (2026-11-26): employees and their open or expired
 * invitations in one table. Rows, statuses and gating come from
 * utils/teamMembers.ts (unit-tested); this file only renders them.
 */
import { Ban, Copy, Eye, RotateCcw, RotateCw, ShieldCheck, X } from "lucide-react";
import { formatDateTime } from "../../utils/findings";
import { expiryText } from "../../utils/invitations";
import { roleDescription, roleLabel } from "../../utils/roles";
import {
  accountActions, dateKindLabel, displayName, invitedByText, lastSignInText, projectAccessText, TEAM_STATUS_LABELS, TEAM_STATUS_TONES,
  teamInvitationActions, type TeamRow, type TeamStatus,
} from "../../utils/teamMembers";
import { Pill } from "../admin/AdminUi";
import { Button } from "../ui/Button";
import { Table, type Column } from "../ui/Table";

export function TeamStatusPill({ status }: { status: TeamStatus }) {
  return <Pill tone={TEAM_STATUS_TONES[status]}>{TEAM_STATUS_LABELS[status]}</Pill>;
}

/** Role label with its one-line description beneath (and as a tooltip). */
export function RoleCell({ role }: { role: string }) {
  const description = roleDescription(role);
  return (
    <span className="block min-w-0" title={description || undefined}>
      <span className="block text-text-main">{roleLabel(role)}</span>
      {description && <span className="hidden text-[11px] text-text-dim lg:block">{description}</span>}
    </span>
  );
}

export type AccountAction = "details" | "role" | "deactivate" | "activate";
export type RowInvitationAction = "resend" | "revoke" | "copy";

interface Props {
  rows: readonly TeamRow[];
  currentRole: string | null | undefined;
  busy: boolean;
  /** Development links returned for invitations, by invitation id. */
  devLinks: Readonly<Record<string, string>>;
  onAccountAction: (row: TeamRow, action: AccountAction) => void;
  onInvitationAction: (row: TeamRow, action: RowInvitationAction) => void;
}

const icon = (Icon: typeof Eye) => <Icon className="h-3.5 w-3.5" aria-hidden="true" />;

export function TeamMembersTable({ rows, currentRole, busy, devLinks, onAccountAction, onInvitationAction }: Props) {
  const columns: Column<TeamRow>[] = [
    { key: "name", header: "Name", render: (r) => (
      <span className="block min-w-0">
        <span className="block truncate font-medium text-text-main">
          {displayName(r)}{r.isSelf && <span className="ml-1 text-text-dim">(you)</span>}
        </span>
        {r.name && <span className="block truncate text-[11px] text-text-dim">{r.email}</span>}
      </span>
    ) },
    { key: "role", header: "Role", render: (r) => <RoleCell role={r.role} /> },
    { key: "status", header: "Status", render: (r) => {
      const expiry = r.invitation ? expiryText(r.invitation) : null;
      return (
        <span className="block">
          <TeamStatusPill status={r.status} />
          {expiry && <span className={`mt-0.5 block text-[11px] ${r.status === "expired" ? "text-warning-fg" : "text-text-dim"}`}>{expiry}</span>}
        </span>
      );
    } },
    { key: "projects", header: "Project access", hideBelow: "sm", render: (r) => projectAccessText(r) },
    { key: "invitedBy", header: "Invited by", hideBelow: "lg", render: (r) => <span className="break-all">{invitedByText(r)}</span> },
    { key: "date", header: "Invited / joined", hideBelow: "md", render: (r) => (
      <span className="block">
        <span className="block text-[11px] text-text-dim">{dateKindLabel(r)}</span>
        <span className="block">{formatDateTime(r.date)}</span>
      </span>
    ) },
    { key: "lastLogin", header: "Last sign-in", hideBelow: "xl", render: (r) => (r.kind === "account" ? lastSignInText(r.lastLoginAt, formatDateTime) : "—") },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => (
      r.kind === "account"
        ? <AccountButtons row={r} currentRole={currentRole} busy={busy} onAction={onAccountAction} />
        : <InvitationButtons row={r} currentRole={currentRole} busy={busy} devLink={devLinks[r.id]} onAction={onInvitationAction} />
    ) },
  ];
  return <Table rows={rows} rowKey={(r) => r.key} caption="Team members" columns={columns} />;
}

function AccountButtons({ row, currentRole, busy, onAction }:
  { row: TeamRow; currentRole: string | null | undefined; busy: boolean; onAction: Props["onAccountAction"] }) {
  const a = accountActions(row, currentRole);
  if (!a.details) return null;
  const who = row.email;
  const active = row.status === "active";
  return (
    <div className="flex flex-wrap items-center justify-end gap-1">
      <Button size="sm" variant="ghost" onClick={() => onAction(row, "details")} aria-label={`Details for ${who}`} icon={icon(Eye)}>Details</Button>
      {(a.changeRole || a.disabledReason) && (
        <Button size="sm" variant="ghost" disabled={busy || !a.changeRole} title={a.changeRole ? undefined : a.disabledReason}
                onClick={() => onAction(row, "role")} aria-label={`Change role for ${who}`} icon={icon(ShieldCheck)}>Change role</Button>
      )}
      {(a.toggleActive || a.disabledReason) && (
        <Button size="sm" variant="ghost" disabled={busy || !a.toggleActive} title={a.toggleActive ? undefined : a.disabledReason}
                onClick={() => onAction(row, active ? "deactivate" : "activate")}
                aria-label={`${active ? "Deactivate" : "Activate"} ${who}`} icon={icon(active ? Ban : RotateCcw)}>
          {active ? "Deactivate" : "Activate"}
        </Button>
      )}
      {a.disabledReason && <span className="sr-only">{a.disabledReason}</span>}
    </div>
  );
}

function InvitationButtons({ row, currentRole, busy, devLink, onAction }:
  { row: TeamRow; currentRole: string | null | undefined; busy: boolean; devLink?: string; onAction: Props["onInvitationAction"] }) {
  const a = teamInvitationActions(row, currentRole);
  if (!a.resend && !a.revoke && !devLink) return null;
  return (
    <div className="flex flex-wrap items-center justify-end gap-1">
      {devLink && (
        <Button size="sm" variant="ghost" onClick={() => onAction(row, "copy")} aria-label={`Copy development link for ${row.email}`}
                icon={icon(Copy)}>Copy development link</Button>
      )}
      {a.resend && (
        <Button size="sm" variant="secondary" disabled={busy} onClick={() => onAction(row, "resend")} aria-label={`Resend invitation to ${row.email}`}
                icon={icon(RotateCw)}>Resend</Button>
      )}
      {a.revoke && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => onAction(row, "revoke")} aria-label={`Revoke invitation to ${row.email}`}
                icon={icon(X)}>Revoke</Button>
      )}
    </div>
  );
}
