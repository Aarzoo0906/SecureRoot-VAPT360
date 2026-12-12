/**
 * #/reset-password?token=… (public). The token is taken into memory and
 * removed from the address bar at once; the new password is checked with
 * the server's rules before sending, and the server re-validates.
 */
import { KeyRound } from "lucide-react";
import { useState, type FormEvent } from "react";
import { FormAlert, PublicCard, publicInputClass } from "../components/auth/PublicCard";
import { Button } from "../components/ui/Button";
import { useOneTimeToken } from "../hooks/useOneTimeToken";
import { useToast } from "../hooks/useToast";
import { ApiError } from "../services/api";
import { confirmPasswordReset } from "../services/auth";
import { passwordRuleError } from "../utils/registration";

interface Props {
  token: string | undefined;
  onDropToken: () => void;
  onSignIn: () => void;
  onForgotPassword: () => void;
}

export function ResetPasswordPage({ token: routeToken, onDropToken, onSignIn, onForgotPassword }: Props) {
  const token = useOneTimeToken(routeToken, onDropToken);
  const toast = useToast();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [errors, setErrors] = useState<{ password?: string; confirm?: string }>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!token) {
    return (
      <PublicCard title="Reset your password" subtitle="This link is missing or incomplete" onBack={onSignIn}>
        <div className="space-y-4">
          <FormAlert>The reset link is invalid. Open the link from the e-mail again, or request a new one.</FormAlert>
          <Button variant="primary" className="w-full justify-center" onClick={onForgotPassword}>Request a new link</Button>
        </div>
      </PublicCard>
    );
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const next = { password: passwordRuleError(password) ?? undefined, confirm: password !== confirm ? "The passwords do not match." : undefined };
    setErrors(next);
    setError(null);
    if (next.password || next.confirm) return;
    setBusy(true);
    try {
      await confirmPasswordReset(token, password);
      toast.success("Password changed", "Sign in with your new password.");
      onSignIn();
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) setError("This reset link is invalid, expired or already used. Request a new one.");
      else if (err instanceof ApiError && err.status === 429) setError("Too many attempts. Wait a few minutes and try again.");
      else if (err instanceof ApiError && err.isValidation) setErrors({ password: err.fieldErrors.new_password ?? err.message });
      else setError(err instanceof ApiError ? err.message : "The password was not changed.");
    } finally {
      setBusy(false);
      setPassword("");
      setConfirm("");
    }
  };

  return (
    <PublicCard title="Choose a new password" subtitle="Your other sessions will end" onBack={onSignIn}>
      <form onSubmit={submit} className="space-y-4" noValidate>
        <label className="block text-xs font-medium text-text-muted">
          New password
          <input type="password" name="new_password" autoComplete="new-password" required value={password}
                 aria-invalid={errors.password ? true : undefined} aria-describedby="reset-password-help"
                 onChange={(e) => { setPassword(e.target.value); setErrors((p) => ({ ...p, password: undefined })); }} className={publicInputClass} />
        </label>
        {errors.password && <p role="alert" className="text-[11px] text-critical-fg">{errors.password}</p>}
        <label className="block text-xs font-medium text-text-muted">
          Confirm new password
          <input type="password" name="confirm_password" autoComplete="new-password" required value={confirm}
                 aria-invalid={errors.confirm ? true : undefined}
                 onChange={(e) => { setConfirm(e.target.value); setErrors((p) => ({ ...p, confirm: undefined })); }} className={publicInputClass} />
        </label>
        {errors.confirm && <p role="alert" className="text-[11px] text-critical-fg">{errors.confirm}</p>}
        <p id="reset-password-help" className="text-[11px] text-text-dim">12–128 characters; not only lower-case letters; no leading or trailing spaces.</p>
        {error && <FormAlert>{error}</FormAlert>}
        <Button type="submit" variant="primary" className="w-full justify-center" disabled={busy || !password || !confirm}
                icon={<KeyRound className="h-4 w-4" aria-hidden="true" />}>
          {busy ? "Saving…" : "Set new password"}
        </Button>
      </form>
    </PublicCard>
  );
}
