/**
 * Approval confirmation. Approval is security-sensitive: it creates the
 * versioned snapshot that makes included assets assessable. The dialog
 * explains the consequences, shows what the new revision would change
 * versus the current one, and requires typing APPROVE. The backend decides
 * whether the approval is allowed; every refusal is shown verbatim-mapped.
 */
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { ApiError } from "../../services/api";
import { approveScope, type Authorization, type ScopeApproval, type ScopeEntry } from "../../services/authorizations";
import { approveBlockers, authorizationErrorMessage, formatDateTime, snapshotDiff } from "../../utils/authorizations";
import { ConfirmDialog } from "../ui/ConfirmDialog";

interface Props {
  open: boolean;
  authorization: Authorization;
  entries: ScopeEntry[];
  latestApproval: ScopeApproval | null;
  onCancel: () => void;
  onApproved: (approval: ScopeApproval) => void;
}

export function ApproveDialog({ open, authorization, entries, latestApproval, onCancel, onApproved }: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const blockers = approveBlockers(authorization, entries.length);
  const included = entries.filter((e) => e.decision === "included").length;
  const excluded = entries.length - included;
  const diff = snapshotDiff(latestApproval, entries);
  const nextVersion = (latestApproval?.version ?? 0) + 1;

  const confirm = async () => {
    if (busy) return;
    setBusy(true); setError(null);
    try {
      onApproved(await approveScope(authorization.id));
    } catch (err) {
      const status = err instanceof ApiError ? err.status : null;
      const detail = err instanceof ApiError ? err.detail : null;
      setError(authorizationErrorMessage(status, detail, "approve"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <ConfirmDialog open={open} title={`Approve scope as revision v${nextVersion}?`} confirmLabel={`Approve v${nextVersion}`} busy={busy}
                   requireText="APPROVE" confirmDisabled={blockers.length > 0} onConfirm={confirm} onCancel={() => { setError(null); onCancel(); }}>
      <div className="space-y-2">
        <p className="flex items-start gap-2"><ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-success-fg" aria-hidden="true" />
          <span>Approval records an immutable snapshot of <span className="text-text-main">{authorization.reference}</span> and its scope
          ({included} included, {excluded} excluded) signed with your name and e-mail. Included assets become assessable only within this authorization's validity window.</span></p>
        <ul className="list-disc space-y-1 pl-5 text-text-muted">
          <li>Any later change to the authorization or its scope invalidates this revision; the scope must then be approved again.</li>
          <li>Approval never covers assets outside the approved scope, and exclusions anywhere in the project still win.</li>
          <li>Scan jobs record the approval revision they were queued under and are re-checked by the worker before execution.</li>
        </ul>
        {latestApproval && (
          <p className="text-text-dim">Compared with v{latestApproval.version} ({formatDateTime(latestApproval.approved_at)}): {diff.unchanged ? "no scope changes" : `${diff.added.length} added, ${diff.removed.length} removed, ${diff.changed.length} decision changed`}.</p>
        )}
        {blockers.length > 0 && (
          <div role="alert" className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-warning-fg">
            <p className="font-medium">The server will refuse this approval:</p>
            <ul className="list-disc pl-5">{blockers.map((b) => <li key={b}>{b}</li>)}</ul>
          </div>
        )}
        {error && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-critical-fg">{error}</p>}
      </div>
    </ConfirmDialog>
  );
}
