/**
 * Step 3 — the backend's authorization decision for the selected asset under
 * module "network", shown verbatim: eligibility, reason, detail, the
 * authorization reference and approval version, plus every evaluation the
 * server performed. The form never decides eligibility itself and never
 * writes `is_in_scope`.
 */
import { ShieldAlert, ShieldCheck } from "lucide-react";
import type { AssetAuthorizationStatus } from "../../services/assets";
import { decisionLabel } from "../../utils/assets";
import { formatDateTime } from "../../utils/findings";
import { StatusBadge } from "../ui/StatusBadge";

const authStatusBadge = { draft: "Draft", active: "Active", revoked: "Revoked" } as const;

interface Props { decision: AssetAuthorizationStatus; onOpenAuthorization?: (id: string) => void; /** Module the decision was requested for (display only). */ module?: string }

export function NetworkAuthorizationReview({ decision: d, onOpenAuthorization, module = "network" }: Props) {
  return (
    <div className="space-y-3 text-xs">
      <p className={`flex items-center gap-1.5 text-sm font-medium ${d.approved ? "text-emerald-300" : "text-amber-200"}`}>
        {d.approved ? <ShieldCheck className="h-4 w-4" aria-hidden="true" /> : <ShieldAlert className="h-4 w-4" aria-hidden="true" />}
        {d.approved ? "Eligible for assessment" : "Not eligible"} — {decisionLabel[d.reason] ?? d.reason}
      </p>
      <p className="text-text-muted">{d.detail}</p>
      <dl className="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-1">
        <dt className="text-text-dim">Authorization</dt>
        <dd className="text-text-main">
          {d.authorization_reference
            ? onOpenAuthorization && d.authorization_id
              ? <button type="button" onClick={() => onOpenAuthorization(d.authorization_id!)} className="font-mono text-primary hover:underline">{d.authorization_reference}</button>
              : <span className="font-mono">{d.authorization_reference}</span>
            : "—"}
        </dd>
        <dt className="text-text-dim">Approval version</dt><dd className="text-text-main">{d.approval_version != null ? `v${d.approval_version}` : "—"}{d.approved_at && <span className="text-text-dim"> · approved {formatDateTime(d.approved_at)}</span>}</dd>
        <dt className="text-text-dim">Evaluated</dt><dd className="text-text-main">{formatDateTime(d.evaluated_at)} (module: {module})</dd>
      </dl>
      {d.evaluations.length > 0 && (
        <details className="rounded-lg border border-border p-2">
          <summary className="cursor-pointer text-text-muted">Evaluations performed by the server ({d.evaluations.length})</summary>
          <ul className="mt-2 space-y-1">
            {d.evaluations.map((e) => (
              <li key={e.authorization_id} className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-text-main">{e.reference}</span>
                <StatusBadge status={authStatusBadge[e.status] ?? "Draft"} />
                <span className="text-text-dim">{e.outcome.replace(/_/g, " ")}: {e.detail}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {!d.approved && <p className="text-text-dim">The server refuses the job until this changes (409). Manage scope on the Authorizations page; this page cannot override the decision.</p>}
    </div>
  );
}
