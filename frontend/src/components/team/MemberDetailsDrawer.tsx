/**
 * Employee details (2026-11-26): basics, project access (the shared
 * UserProjectAccess section, organisation scope), the invitations sent to
 * this e-mail, and recent activity (GET /organization/users/{id}/activity).
 * Read-only; changes are made from the list's row actions.
 */
import { History } from "lucide-react";
import { useResource } from "../../hooks/useResource";
import { getOrganizationUserActivity, type Invitation } from "../../services/organization";
import { formatDateTime } from "../../utils/findings";
import { invitationStatusDisplay } from "../../utils/invitations";
import { roleDescription, roleLabel } from "../../utils/roles";
import { displayName, invitedByText, lastSignInText, NO_ACTIVITY, type TeamRow } from "../../utils/teamMembers";
import { DetailRow, Pill } from "../admin/AdminUi";
import { UserProjectAccess } from "../admin/UserProjectAccess";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { SkeletonRows } from "../ui/Skeleton";
import { EmptyState, ErrorState } from "../ui/States";
import { TeamStatusPill } from "./TeamMembersTable";

interface Props {
  row: TeamRow | null;
  /** Every invitation sent to this e-mail (all statuses), newest first. */
  invitations: readonly Invitation[];
  onClose: () => void;
}

export function MemberDetailsDrawer({ row, invitations, onClose }: Props) {
  const account = row?.kind === "account" ? row : null;
  return (
    <Drawer open={account !== null} onClose={onClose} size="lg" title={account ? displayName(account) : "Employee details"}
            description={account?.email} footer={<Button variant="ghost" onClick={onClose}>Close</Button>}>
      {account && (
        <>
          <dl aria-label="Employee details">
            <DetailRow label="Name">{account.name ?? "—"}</DetailRow>
            <DetailRow label="E-mail">{account.email}</DetailRow>
            <DetailRow label="Role">
              <span className="block">{roleLabel(account.role)}</span>
              {roleDescription(account.role) && <span className="block text-[11px] text-text-dim">{roleDescription(account.role)}</span>}
            </DetailRow>
            <DetailRow label="Status"><TeamStatusPill status={account.status} /></DetailRow>
            <DetailRow label="Joined">{formatDateTime(account.date)}</DetailRow>
            <DetailRow label="Invited by">{invitedByText(account)}</DetailRow>
            <DetailRow label="Last sign-in">{lastSignInText(account.lastLoginAt, formatDateTime)}</DetailRow>
          </dl>
          <UserProjectAccess scope="organization" userId={account.id} />
          <InvitationHistory invitations={invitations} />
          <RecentActivity userId={account.id} />
        </>
      )}
    </Drawer>
  );
}

function SectionHeading({ id, children }: { id: string; children: string }) {
  return (
    <h3 id={id} className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-dim">
      <History className="h-3.5 w-3.5" aria-hidden="true" />{children}
    </h3>
  );
}

function InvitationHistory({ invitations }: { invitations: readonly Invitation[] }) {
  return (
    <section aria-labelledby="member-invitations-heading" className="mt-5">
      <SectionHeading id="member-invitations-heading">Invitation history</SectionHeading>
      <div className="mt-2 overflow-hidden rounded-lg border border-border">
        {invitations.length === 0 ? (
          <EmptyState compact title="No invitations recorded for this e-mail." />
        ) : (
          <ul className="divide-y divide-border text-xs">
            {invitations.map((inv) => {
              const status = invitationStatusDisplay(inv.status);
              return (
                <li key={inv.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
                  <span className="min-w-0">
                    <span className="block text-text-main">Sent {formatDateTime(inv.created_at)} as {roleLabel(inv.role)}</span>
                    <span className="block text-[11px] text-text-dim">
                      By {inv.invited_by_name || inv.invited_by_email || "—"}
                      {inv.accepted_at ? ` · accepted ${formatDateTime(inv.accepted_at)}` : ""}
                    </span>
                  </span>
                  <Pill tone={status.tone}>{status.label}</Pill>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}

function RecentActivity({ userId }: { userId: string }) {
  const activity = useResource(`org-user-activity:${userId}`, (signal) => getOrganizationUserActivity(userId, signal));
  return (
    <section aria-labelledby="member-activity-heading" className="mt-5">
      <SectionHeading id="member-activity-heading">Recent activity</SectionHeading>
      <div className="mt-2 overflow-hidden rounded-lg border border-border">
        {activity.state.kind === "loading" && <SkeletonRows rows={3} label="Loading recent activity" className="px-3" />}
        {activity.state.kind === "error" && (
          <ErrorState compact title="Recent activity could not be loaded" message={activity.state.message} onRetry={activity.reload} />
        )}
        {activity.state.kind === "ready" && (activity.state.data.length === 0 ? (
          <EmptyState compact title={NO_ACTIVITY} />
        ) : (
          <ul className="divide-y divide-border text-xs" aria-label="Recent activity">
            {activity.state.data.map((e, i) => (
              <li key={`${e.occurred_at}:${i}`} className="px-4 py-2">
                <span className="block text-text-main">{e.detail}</span>
                <span className="block text-[11px] text-text-dim">
                  {e.actor_name ? `${e.actor_name} · ` : ""}{formatDateTime(e.occurred_at)}
                </span>
              </li>
            ))}
          </ul>
        ))}
      </div>
    </section>
  );
}
