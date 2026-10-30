import type { FindingStatus, IntegrationStatus, ScanStatus } from "../../types";

type BadgeStatus = ScanStatus | FindingStatus | IntegrationStatus;

const styles: Record<BadgeStatus, string> = {
  // Scan lifecycle
  Queued: "bg-info/15 text-slate-300 ring-info/40",
  Running: "bg-primary/15 text-blue-300 ring-primary/40",
  Completed: "bg-success/15 text-emerald-300 ring-success/40",
  Failed: "bg-critical/15 text-red-300 ring-critical/40",
  Cancelled: "bg-warning/15 text-amber-300 ring-warning/40",
  // Finding workflow
  Open: "bg-critical/15 text-red-300 ring-critical/40",
  "In Review": "bg-primary/15 text-blue-300 ring-primary/40",
  Confirmed: "bg-high/15 text-orange-300 ring-high/40",
  "False Positive": "bg-info/15 text-slate-300 ring-info/40",
  Resolved: "bg-success/15 text-emerald-300 ring-success/40",
  // Integration state
  "Not configured": "bg-info/15 text-slate-300 ring-info/40",
  Preview: "bg-warning/15 text-amber-300 ring-warning/40",
  Connected: "bg-success/15 text-emerald-300 ring-success/40",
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
