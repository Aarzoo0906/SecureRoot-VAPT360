/**
 * Super Admin user management building blocks (2026-11-25), used by
 * Platform → Organisations: the users table (per-organisation drawer and the
 * cross-organisation section), the filter toolbar and the user detail drawer.
 * Gating, wording and grouping live in utils/platformUsers.ts (unit-tested).
 */
import { Ban, Eye, RotateCcw, Search, ShieldCheck, X } from "lucide-react";
import type { ReactNode } from "react";
import type { LoadState } from "../../utils/loadState";
import type { PlatformOrganization, PlatformUser, PlatformUserDetail } from "../../services/platform";
import { formatDateTime } from "../../utils/findings";
import {
  roleDisplay, SEARCH_MAX, statusActionBlockedReason, statusActionFor, statusLabel, type PlatformUserFilters, type StatusAction,
} from "../../utils/platformUsers";
import { ROLE_LABELS } from "../../utils/roles";
import { Button } from "../ui/Button";
import { Drawer } from "../ui/Drawer";
import { FilterSelect } from "../ui/FormField";
import { ResourceState } from "../ui/States";
import { Table, type Column } from "../ui/Table";
import { DetailRow, Pill } from "./AdminUi";
import { UserProjectAccess } from "./UserProjectAccess";

export type StatusRequest = (user: PlatformUser, action: StatusAction) => void;

/** Organisation Admin as a badge; Analyst and Viewer as plain text. */
export function RoleBadge({ role }: { role: string }) {
  const d = roleDisplay(role);
  if (!d.isOrgAdmin) return <span className="text-xs text-text-muted">{d.label}</span>;
  return (
    <Pill tone="primary">
      <ShieldCheck className="mr-1 h-3 w-3" aria-hidden="true" />{d.label}
    </Pill>
  );
}

export function UserStatusPill({ active }: { active: boolean }) {
  return <Pill tone={active ? "success" : "info"}>{statusLabel(active)}</Pill>;
}

/** The status button for one user, or nothing. Disabled with a visible reason for the last active admin. */
export function StatusActionButton({ user, currentRole, busy, onStatus, showReason = "short" }:
  { user: PlatformUser; currentRole: string | null | undefined; busy: boolean; onStatus: StatusRequest; showReason?: "short" | "full" }) {
  const action = statusActionFor(user, currentRole);
  if (!action) return null;
  const blocked = statusActionBlockedReason(user, action);
  const reasonId = `status-reason-${user.id}`;
  return (
    <span className="inline-flex flex-col items-end gap-0.5">
      <Button size="sm" variant={action === "deactivate" ? "ghost" : "secondary"} disabled={busy || blocked !== null}
              title={blocked ?? undefined} aria-describedby={blocked ? reasonId : undefined}
              aria-label={`${action === "deactivate" ? "Deactivate" : "Activate"} ${user.email}`}
              onClick={() => onStatus(user, action)}
              icon={action === "deactivate" ? <Ban className="h-3.5 w-3.5" aria-hidden="true" /> : <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}>
        {action === "deactivate" ? "Deactivate" : "Activate"}
      </Button>
      {blocked && (
        <span id={reasonId} className={`text-[11px] text-warning-fg ${showReason === "full" ? "max-w-xs text-right" : ""}`}>
          {showReason === "full" ? blocked : "Last active admin"}
        </span>
      )}
    </span>
  );
}

interface UsersTableProps {
  rows: readonly PlatformUser[];
  caption: string;
  currentRole: string | null | undefined;
  busy: boolean;
  showOrganization?: boolean;
  dense?: boolean;
  onDetails: (user: PlatformUser) => void;
  onStatus: StatusRequest;
}

export function PlatformUsersTable({ rows, caption, currentRole, busy, showOrganization = false, dense = false, onDetails, onStatus }: UsersTableProps) {
  const columns: Column<PlatformUser>[] = [
    { key: "name", header: "User", render: (r) => (
      <span className="block min-w-0">
        <span className="block truncate font-medium text-text-main">{r.full_name}</span>
        <span className="block truncate text-[11px] text-text-dim">{r.email}</span>
      </span>
    ) },
    ...(showOrganization ? [{ key: "organization", header: "Organisation", render: (r: PlatformUser) => (
      <span className="block min-w-0">
        <span className="block truncate text-text-main">{r.organization_name}</span>
        <span className="block truncate font-mono text-[11px] text-text-dim">
          {r.organization_slug}{r.organization_status === "suspended" ? " · suspended" : ""}
        </span>
      </span>
    ) } satisfies Column<PlatformUser>] : []),
    { key: "role", header: "Account role", render: (r) => <RoleBadge role={r.role} /> },
    { key: "status", header: "Status", render: (r) => <UserStatusPill active={r.is_active} /> },
    { key: "created", header: "Created", hideBelow: "lg", render: (r) => formatDateTime(r.created_at) },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (r) => (
      <div className="flex flex-wrap items-start justify-end gap-1">
        <Button size="sm" variant="ghost" onClick={() => onDetails(r)} aria-label={`Details for ${r.email}`}
                icon={<Eye className="h-3.5 w-3.5" aria-hidden="true" />}>Details</Button>
        <StatusActionButton user={r} currentRole={currentRole} busy={busy} onStatus={onStatus} />
      </div>
    ) },
  ];
  return <Table rows={rows} rowKey={(r) => r.id} caption={caption} dense={dense} columns={columns} />;
}

const ROLE_FILTER_OPTIONS = (["admin", "analyst", "viewer"] as const).map((value) => ({ value, label: ROLE_LABELS[value] }));
const STATUS_FILTER_OPTIONS = [{ value: "active" as const, label: "Active" }, { value: "inactive" as const, label: "Inactive" }];

/** Organisation / role / status selects and a search box for GET /platform/users. */
export function PlatformUserFiltersBar({ filters, organizations, onChange, summary }:
  { filters: PlatformUserFilters; organizations: readonly PlatformOrganization[]; onChange: (next: PlatformUserFilters) => void; summary?: ReactNode }) {
  const orgOptions = [...organizations].sort((a, b) => a.name.localeCompare(b.name)).map((o) => ({ value: o.id, label: o.name }));
  return (
    <div className="flex flex-wrap items-end gap-3 px-5 py-3">
      <label className="flex min-w-0 flex-1 basis-56 items-center gap-2 rounded-lg border border-border-strong bg-surface-card px-2.5 py-1.5 text-xs sm:max-w-sm">
        <Search className="h-3.5 w-3.5 shrink-0 text-text-dim" aria-hidden="true" />
        <input type="search" value={filters.search} maxLength={SEARCH_MAX} onChange={(e) => onChange({ ...filters, search: e.target.value })}
               placeholder="Search name or e-mail" aria-label="Search users"
               className="min-w-0 flex-1 bg-transparent text-text-main placeholder:text-text-dim focus:outline-none" />
        {filters.search && (
          <button type="button" onClick={() => onChange({ ...filters, search: "" })} aria-label="Clear search" className="rounded p-0.5 text-text-dim hover:text-text-main">
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        )}
      </label>
      <FilterSelect label="Organisation" value={filters.organizationId} options={orgOptions} placeholder="All organisations"
                    onChange={(v) => onChange({ ...filters, organizationId: v })} />
      <FilterSelect label="Role" value={filters.role} options={ROLE_FILTER_OPTIONS} placeholder="All roles"
                    onChange={(v) => onChange({ ...filters, role: v })} />
      <FilterSelect label="Status" value={filters.status} options={STATUS_FILTER_OPTIONS} placeholder="Any status"
                    onChange={(v) => onChange({ ...filters, status: v })} />
      {summary && <p className="pb-2 text-xs text-text-muted" aria-live="polite">{summary}</p>}
    </div>
  );
}

/** Read-only account details plus the status action (when allowed). */
export function PlatformUserDetailDrawer({ open, state, onRetry, onClose, currentRole, busy, onStatus }:
  { open: boolean; state: LoadState<PlatformUserDetail>; onRetry: () => void; onClose: () => void;
    currentRole: string | null | undefined; busy: boolean; onStatus: StatusRequest }) {
  const loaded = state.kind === "ready" ? state.data : null;
  return (
    <Drawer open={open} onClose={onClose} size="lg" title={loaded ? loaded.full_name : "User details"} description={loaded?.email ?? "Account details only; no tenant data."}
            footer={<>
              <Button variant="ghost" onClick={onClose}>Close</Button>
              {loaded && <StatusActionButton user={loaded} currentRole={currentRole} busy={busy} onStatus={onStatus} showReason="full" />}
            </>}>
      {open && (
        <ResourceState state={state} onRetry={onRetry} compact>
          {(u) => (
            <>
            <dl aria-label="User details">
              <DetailRow label="Organisation">
                {u.organization_name} <span className="font-mono text-text-dim">({u.organization_slug})</span>
                {u.organization_status === "suspended" && <> <Pill tone="warning">Suspended</Pill></>}
              </DetailRow>
              <DetailRow label="Account role"><RoleBadge role={u.role} /></DetailRow>
              <DetailRow label="Status"><UserStatusPill active={u.is_active} /></DetailRow>
              <DetailRow label="Created">{formatDateTime(u.created_at)}</DetailRow>
              <DetailRow label="Updated">{formatDateTime(u.updated_at)}</DetailRow>
              <DetailRow label="Password changed">{u.password_changed_at ? formatDateTime(u.password_changed_at) : "Never"}</DetailRow>
              <DetailRow label="Invited by">{u.invited_by_email ?? "—"}</DetailRow>
              <DetailRow label="Invitation accepted">{u.invitation_accepted_at ? formatDateTime(u.invitation_accepted_at) : "—"}</DetailRow>
            </dl>
            {!u.manageable && (
              <p className="mt-3 text-[11px] text-text-dim">
                Analysts and Viewers are managed by their Organisation Admin; the platform cannot change their status.
              </p>
            )}
            {/* Loads only while the drawer is open and this user's details are shown. */}
            <UserProjectAccess scope="platform" userId={u.id} />
            </>
          )}
        </ResourceState>
      )}
    </Drawer>
  );
}
