import type { FindingStatus, IntegrationStatus, ScanStatus } from "../../types";

/** Project lifecycle labels (services/clients.ts `projectStatusLabel`). */
export type ProjectStatusLabel = "Planning" | "Active" | "On hold" | "Archived";

/** Authorization lifecycle as reported by the backend's `effective_status`. */
export type AuthorizationStatusLabel = "Draft" | "Pending" | "Expired" | "Revoked";

/** Client relationship labels (services/clients.ts `clientStatusLabel`; "Active" shares the project style). */
export type ClientStatusBadgeLabel = "Active" | "Prospect" | "Inactive";

type BadgeStatus = ScanStatus | FindingStatus | IntegrationStatus | ProjectStatusLabel | AuthorizationStatusLabel | ClientStatusBadgeLabel;

const styles: Record<BadgeStatus, string> = {
  // Client relationship
  Prospect: "bg-secondary/15 text-secondary-fg ring-secondary/40",
  Inactive: "bg-info/15 text-text-muted ring-info/40",
  // Authorization lifecycle ("Active" shares the project style)
  Draft: "bg-info/15 text-text-muted ring-info/40",
  Pending: "bg-primary/15 text-primary-fg ring-primary/40",
  Expired: "bg-warning/15 text-warning-fg ring-warning/40",
  Revoked: "bg-critical/15 text-critical-fg ring-critical/40",
  // Project lifecycle ("Completed" shares the scan style below)
  Planning: "bg-info/15 text-text-muted ring-info/40",
  Active: "bg-success/15 text-success-fg ring-success/40",
  "On hold": "bg-warning/15 text-warning-fg ring-warning/40",
  Archived: "bg-info/15 text-text-muted ring-info/40",
  // Scan lifecycle
  Queued: "bg-info/15 text-text-muted ring-info/40",
  Running: "bg-primary/15 text-primary-fg ring-primary/40",
  Completed: "bg-success/15 text-success-fg ring-success/40",
  Failed: "bg-critical/15 text-critical-fg ring-critical/40",
  Cancelled: "bg-warning/15 text-warning-fg ring-warning/40",
  // Finding workflow
  New: "bg-critical/15 text-critical-fg ring-critical/40",
  Confirmed: "bg-high/15 text-high-fg ring-high/40",
  "In Progress": "bg-primary/15 text-primary-fg ring-primary/40",
  Resolved: "bg-success/15 text-success-fg ring-success/40",
  "Accepted Risk": "bg-warning/15 text-warning-fg ring-warning/40",
  "False Positive": "bg-info/15 text-text-muted ring-info/40",
  // Integration state
  Integrated: "bg-success/15 text-success-fg ring-success/40",
  "In Development": "bg-primary/15 text-primary-fg ring-primary/40",
  Planned: "bg-info/15 text-text-muted ring-info/40",
  "Import Support": "bg-secondary/15 text-secondary-fg ring-secondary/40",
  "Not configured": "bg-info/15 text-text-muted ring-info/40",
  Preview: "bg-warning/15 text-warning-fg ring-warning/40",
  Connected: "bg-success/15 text-success-fg ring-success/40",
};

interface StatusBadgeProps {
  status: BadgeStatus;
  pulse?: boolean;
}

export function StatusBadge({ status, pulse = status === "Running" }: StatusBadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${styles[status]}`}
    >
      {pulse && (
        <span className="relative flex h-1.5 w-1.5">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-current opacity-60" />
          <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-current" />
        </span>
      )}
      {status}
    </span>
  );
}
