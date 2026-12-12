/**
 * #/accept-invitation?token=… (public). Shows who invited the address and
 * with which role (POST /auth/invitations/preview, token in the body), then
 * creates the account (POST /auth/invitations/accept) and sends the person
 * to sign in with a success message. The token leaves the address bar at once.
 */
import { UserPlus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { DetailRow } from "../components/admin/AdminUi";
import { FormAlert, PublicCard, publicInputClass } from "../components/auth/PublicCard";
import { Button } from "../components/ui/Button";
import { LoadingState } from "../components/ui/States";
import { useOneTimeToken } from "../hooks/useOneTimeToken";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { acceptInvitation, previewInvitation } from "../services/auth";
import { formatDateTime } from "../utils/findings";
import { passwordRuleError } from "../utils/registration";
import { roleLabel } from "../utils/roles";

interface Props {
  token: string | undefined;
  onDropToken: () => void;
  onSignIn: () => void;
}

export function AcceptInvitationPage({ token: routeToken, onDropToken, onSignIn }: Props) {
  const token = useOneTimeToken(routeToken, onDropToken);
  const toast = useToast();
  const preview = useResource(`invitation-preview:${token ?? ""}`, (signal) => previewInvitation(token ?? "", signal), { enabled: Boolean(token) });
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [errors, setErrors] = useState<{ fullName?: string; password?: string; confirm?: string }>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const invalid = (
    <div className="space-y-4">
      <FormAlert>This invitation link is invalid, expired, revoked or already used. Ask your Organisation Admin for a new invitation.</FormAlert>
      <Button variant="secondary" className="w-full justify-center" onClick={onSignIn}>Go to sign in</Button>
    </div>
  );

  if (!token) return <PublicCard title="Accept invitation" subtitle="This link is missing or incomplete" onBack={onSignIn}>{invalid}</PublicCard>;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const name = fullName.trim();
    const next = {
      fullName: !name ? "Enter your full name." : name.length > 150 ? "Use at most 150 characters." : undefined,
      password: passwordRuleError(password) ?? undefined,
      confirm: password !== confirm ? "The passwords do not match." : undefined,
    };
    setErrors(next);
    setError(null);
    if (next.fullName || next.password || next.confirm) return;
    setBusy(true);
    try {
      await acceptInvitation(token, name, password);
      toast.success("Account created", "Sign in with your e-mail address and the password you chose.");
      onSignIn();
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) setError("This invitation is no longer valid (expired, revoked or already used).");
      else if (err instanceof ApiError && err.status === 409) setError(err.detail ?? "An account with this e-mail address already exists. Sign in instead.");
      else if (err instanceof ApiError && err.status === 429) setError("Too many attempts. Wait a few minutes and try again.");
      else if (err instanceof ApiError && err.isValidation) setErrors({ fullName: err.fieldErrors.full_name, password: err.fieldErrors.password ?? (err.fieldErrors.full_name ? undefined : err.message) });
      else setError(err instanceof ApiError ? err.message : "The account was not created.");
    } finally {
      setBusy(false);
      setPassword("");
      setConfirm("");
    }
  };

  const state = preview.state;
  return (
    <PublicCard title="Accept invitation" subtitle="Create your AutoInspect by SecureRoot account" onBack={onSignIn}>
      {state.kind === "loading" && <LoadingState compact>Checking the invitation…</LoadingState>}
      {state.kind === "error" && (
        state.error instanceof ApiError && (state.error.status === 400 || state.error.isValidation) ? invalid : (
          <div className="space-y-3">
            <FormAlert>{state.message}</FormAlert>
            <Button size="sm" onClick={preview.reload}>Retry</Button>
          </div>
        )
      )}
      {state.kind === "ready" && (
        <div className="space-y-5">
          <dl className="rounded-lg border border-border px-3">
            <DetailRow label="Organisation">{state.data.organization_name}</DetailRow>
            <DetailRow label="E-mail">{state.data.email}</DetailRow>
            <DetailRow label="Role">{roleLabel(state.data.role)}</DetailRow>
            <DetailRow label="Invitation expires">{formatDateTime(state.data.expires_at)}</DetailRow>
          </dl>
          <form onSubmit={submit} className="space-y-4" noValidate>
            <label className="block text-xs font-medium text-text-muted">
              Full name
              <input type="text" name="full_name" autoComplete="name" required value={fullName} maxLength={150}
                     aria-invalid={errors.fullName ? true : undefined}
                     onChange={(e) => { setFullName(e.target.value); setErrors((p) => ({ ...p, fullName: undefined })); }} className={publicInputClass} />
            </label>
            {errors.fullName && <p role="alert" className="text-[11px] text-critical-fg">{errors.fullName}</p>}
            <label className="block text-xs font-medium text-text-muted">
              Password
              <input type="password" name="password" autoComplete="new-password" required value={password}
                     aria-invalid={errors.password ? true : undefined} aria-describedby="invite-password-help"
                     onChange={(e) => { setPassword(e.target.value); setErrors((p) => ({ ...p, password: undefined })); }} className={publicInputClass} />
            </label>
            {errors.password && <p role="alert" className="text-[11px] text-critical-fg">{errors.password}</p>}
            <label className="block text-xs font-medium text-text-muted">
              Confirm password
              <input type="password" name="confirm_password" autoComplete="new-password" required value={confirm}
                     aria-invalid={errors.confirm ? true : undefined}
                     onChange={(e) => { setConfirm(e.target.value); setErrors((p) => ({ ...p, confirm: undefined })); }} className={publicInputClass} />
            </label>
            {errors.confirm && <p role="alert" className="text-[11px] text-critical-fg">{errors.confirm}</p>}
            <p id="invite-password-help" className="text-[11px] text-text-dim">12–128 characters; not only lower-case letters; no leading or trailing spaces.</p>
            {error && <FormAlert>{error}</FormAlert>}
            <Button type="submit" variant="primary" className="w-full justify-center" disabled={busy || !fullName || !password || !confirm}
                    icon={<UserPlus className="h-4 w-4" aria-hidden="true" />}>
              {busy ? "Creating account…" : "Create account"}
            </Button>
          </form>
        </div>
      )}
    </PublicCard>
  );
}
