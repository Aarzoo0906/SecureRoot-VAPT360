/**
 * Revocation: admin only, reason mandatory, irreversible through the API.
 * The reason is stored on the authorization row (the audit event records
 * only that one was given).
 */
import { useState } from "react";
import { ApiError } from "../../services/api";
import { revokeAuthorization, type Authorization } from "../../services/authorizations";
import { AUTHORIZATION_LIMITS, authorizationErrorMessage } from "../../utils/authorizations";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { FormField, Textarea } from "../ui/FormField";

interface Props {
  open: boolean;
  authorization: Authorization;
  onCancel: () => void;
  onRevoked: (authorization: Authorization) => void;
}

export function RevokeDialog({ open, authorization, onCancel, onRevoked }: Props) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reasonOk = reason.trim().length > 0 && reason.length <= AUTHORIZATION_LIMITS.reason;

  const confirm = async () => {
    if (busy) return;
    if (!reasonOk) { setError("A reason is required to revoke."); return; }
    setBusy(true); setError(null);
    try {
      onRevoked(await revokeAuthorization(authorization.id, { reason: reason.trim() }));
      setReason("");
    } catch (err) {
      const status = err instanceof ApiError ? err.status : null;
      const detail = err instanceof ApiError ? err.detail : null;
      setError(authorizationErrorMessage(status, detail, "revoke"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <ConfirmDialog open={open} title={`Revoke ${authorization.reference}?`} tone="danger" confirmLabel="Revoke authorization" busy={busy}
                   requireText={reasonOk ? authorization.reference : undefined} confirmDisabled={!reasonOk}
                   onConfirm={confirm} onCancel={() => { setError(null); setReason(""); onCancel(); }}>
      <div className="space-y-3">
        <p>Revocation is <span className="text-text-main">irreversible</span> through the current API: the authorization cannot be edited, its scope is frozen,
          {authorization.current_approval_id ? ` approval v${authorization.current_approval_version} is invalidated,` : ""} and nothing under it can be assessed. Record a new authorization if permission is granted again.</p>
        <FormField label="Reason" required error={error && !reasonOk ? error : undefined} hint="Kept on the authorization record for the audit trail.">
          {(c) => <Textarea {...c} value={reason} onChange={(e) => { setReason(e.target.value); setError(null); }} rows={3} maxLength={AUTHORIZATION_LIMITS.reason} disabled={busy} />}
        </FormField>
        {reasonOk && <p className="text-[11px] text-text-dim">Then type the reference below to confirm.</p>}
        {error && reasonOk && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-critical-fg">{error}</p>}
      </div>
    </ConfirmDialog>
  );
}
