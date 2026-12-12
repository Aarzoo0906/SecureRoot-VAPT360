/**
 * "Project access" section for a user detail drawer (2026-11-25), shared by
 * Team Members (Organisation Admin, organisation scope) and Platform →
 * Organisations (Super Admin, platform scope).
 *
 * Organisation scope (2026-11-26, client-facing wording): no Origin column,
 * the access column reads "Access level" and a lowered level is explained as
 * "limited by their role".
 *
 * - Organisation Admins: an organisation-level notice with the project count.
 *   Their reach comes from the account role, so it is never listed as
 *   memberships.
 * - Analysts / Viewers: their explicit project assignments, with the
 *   membership role next to the effective role (never more than the account
 *   role allows; a lower effective role is flagged "limited by account role").
 * - Platform scope (Super Admin): project names and codes are tenant data and
 *   are never shown (migration d5f7a9c1e3b2); rows are labelled by project
 *   UUID ("Project ID 1a2b3c4d") with the full UUID beneath.
 *
 * Read-only: no membership or role management here. Loads only when the
 * signed-in role may see the overview (utils/userProjects.ts) and a user is
 * selected; wording, sorting and gating are unit-tested there.
 */
import { Building2, FolderKanban } from "lucide-react";
import { useAuth } from "../../hooks/useAuth";
import { useResource } from "../../hooks/useResource";
import { getOrganizationUserProjects, type UserProjectAccess as Access } from "../../services/organization";
import { getPlatformUserProjects } from "../../services/platform";
import { formatDateTime } from "../../utils/findings";
import {
  assignmentRows, canViewUserProjects, LIMITED_HINT, NO_ASSIGNMENTS, PLATFORM_NAMES_HIDDEN, PROJECT_STATUS_LABELS, userProjectsKey,
  userProjectsSummary,
  type AssignmentRow, type UserProjectsScope,
} from "../../utils/userProjects";
import { SkeletonRows } from "../ui/Skeleton";
import { StatusBadge } from "../ui/StatusBadge";
import { EmptyState, ErrorState } from "../ui/States";
import { Table, type Column } from "../ui/Table";
import { Pill } from "./AdminUi";

interface Props {
  scope: UserProjectsScope;
  /** The user to load; null loads nothing (drawer closed / no user yet). */
  userId: string | null;
}

/** Client-facing hint for organisation scope; platform scope keeps LIMITED_HINT. */
const ORG_LIMITED_HINT = "limited by their role";

const loaders: Record<UserProjectsScope, (id: string, signal: AbortSignal) => Promise<Access>> = {
  organization: getOrganizationUserProjects,
  platform: getPlatformUserProjects,
};

export function UserProjectAccess({ scope, userId }: Props) {
  const { user: me } = useAuth();
  const allowed = canViewUserProjects(me?.role, scope);
  const enabled = allowed && Boolean(userId);
  const access = useResource(userProjectsKey(scope, userId), (signal) => loaders[scope](userId ?? "", signal), { enabled });
  if (!enabled) return null;

  return (
    <section aria-labelledby="user-project-access-heading" className="mt-5">
      <h3 id="user-project-access-heading" className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-dim">
        <FolderKanban className="h-3.5 w-3.5" aria-hidden="true" />Project access
      </h3>
      <div className="mt-2 overflow-hidden rounded-lg border border-border">
        {access.state.kind === "loading" && <SkeletonRows rows={3} label="Loading project access" className="px-3" />}
        {access.state.kind === "error" && (
          <ErrorState compact title="Project access could not be loaded" message={access.state.message} onRetry={access.reload} />
        )}
        {access.state.kind === "ready" && <AccessBody data={access.state.data} scope={scope} />}
      </div>
    </section>
  );
}

function AccessBody({ data, scope }: { data: Access; scope: UserProjectsScope }) {
  const platform = scope === "platform";
  if (data.organization_wide_access) {
    return (
      <div role="note" aria-label="Organisation-level access" className="flex items-start gap-3 bg-primary/10 px-4 py-3 text-xs">
        <Building2 className="mt-0.5 h-4 w-4 shrink-0 text-primary-fg" aria-hidden="true" />
        <div className="min-w-0">
          <p className="font-semibold text-text-main">Organisation-level access</p>
          <p className="mt-0.5 text-text-muted">{userProjectsSummary(data)}.</p>
          <p className="mt-1 text-[11px] text-text-dim">
            {platform
              ? "This comes from the account role, not from project memberships, so no assignments are listed."
              : "Organisation Admins can access every project, so no individual projects are listed."}
          </p>
        </div>
      </div>
    );
  }
  const rows = assignmentRows(data, scope);
  if (rows.length === 0) return <EmptyState compact title={NO_ASSIGNMENTS} />;
  return (
    <>
      <p className="border-b border-border px-4 py-2 text-xs text-text-muted" aria-live="polite">{userProjectsSummary(data)}</p>
      {platform && <p role="note" className="border-b border-border px-4 py-2 text-[11px] text-text-dim">{PLATFORM_NAMES_HIDDEN}</p>}
      <Table rows={rows} rowKey={(r) => r.key} caption="Project assignments" dense columns={columns(platform)} />
    </>
  );
}

/** Platform scope adds the organisation and origin columns; organisation scope shows neither. */
function columns(platform: boolean): Column<AssignmentRow>[] {
  const limitedHint = platform ? LIMITED_HINT : ORG_LIMITED_HINT;
  return [
    { key: "project", header: "Project", render: (r) => r.nameHidden ? (
      <span className="block min-w-0">
        <span className="block truncate font-medium text-text-main">{r.projectLabel}</span>
        <span className="block truncate font-mono text-[11px] text-text-dim" title={r.projectId}>{r.projectId}</span>
      </span>
    ) : (
      <span className="block min-w-0">
        <span className="block truncate font-medium text-text-main">{r.projectName}</span>
        {r.projectCode && <span className="block truncate font-mono text-[11px] text-text-dim">{r.projectCode}</span>}
      </span>
    ) },
    ...(platform ? [{ key: "organization", header: "Organisation", render: (r: AssignmentRow) => r.organizationName } satisfies Column<AssignmentRow>] : []),
    { key: "status", header: "Status", render: (r) => {
      const label = (PROJECT_STATUS_LABELS as Record<string, (typeof PROJECT_STATUS_LABELS)[keyof typeof PROJECT_STATUS_LABELS]>)[r.status];
      return label ? <StatusBadge status={label} /> : <Pill tone="info">{r.statusLabel}</Pill>;
    } },
    { key: "projectRole", header: "Project role", render: (r) => r.projectRoleLabel },
    { key: "effectiveRole", header: "Access level", render: (r) => (
      <span className="block">
        <span className="block text-text-main">{r.effectiveRoleLabel}</span>
        {r.limited && <span className="block text-[11px] text-warning-fg">{limitedHint}</span>}
      </span>
    ) },
    ...(platform ? [{ key: "origin", header: "Origin", hideBelow: "sm", render: (r: AssignmentRow) => r.originLabel } satisfies Column<AssignmentRow>] : []),
    { key: "assigned", header: "Assigned", hideBelow: "md", render: (r) => formatDateTime(r.assignedAt) },
  ];
}
