/**
 * #/forgot-password (public). Asks the server to e-mail a reset link. The
 * answer is the same whether or not the account exists, so the page never
 * reveals which addresses are registered. In development without a mail
 * server the backend returns the link itself; it is shown in a clearly
 * labelled "Development only" box.
 */
import { Mail } from "lucide-react";
import { useState, type FormEvent } from "react";
import { DevLinkBox } from "../components/admin/AdminUi";
import { FormAlert, PublicCard, publicInputClass } from "../components/auth/PublicCard";
import { Button } from "../components/ui/Button";
import { ApiError } from "../services/api";
import { requestPasswordReset } from "../services/auth";
import { emailError } from "../utils/organization";

export function ForgotPasswordPage({ onBack }: { onBack: () => void }) {
  const [email, setEmail] = useState("");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState<{ detail: string; devUrl: string | null } | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const problem = emailError(email);
    setFieldError(problem);
    setError(null);
    if (problem) return;
    setBusy(true);
    try {
      const res = await requestPasswordReset(email.trim());
      setSent({ detail: res.detail, devUrl: res.dev_reset_url });
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) setError("Too many requests. Wait a few minutes and try again.");
      else if (err instanceof ApiError && err.isValidation) setFieldError("Enter a valid e-mail address.");
      else setError(err instanceof ApiError ? err.message : "The request failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <PublicCard title="Reset your password" subtitle="We will e-mail you a one-time link" onBack={onBack}>
      {sent ? (
        <div className="space-y-4">
          <FormAlert tone="success">{sent.detail}</FormAlert>
          <p className="text-xs text-text-muted">The link expires after a short time and works once. Check your spam folder if nothing arrives.</p>
          {sent.devUrl && (
            <DevLinkBox title="Development only" url={sent.devUrl}
                        note="No mail server is configured, so the backend returned the reset link here. This never happens in production." />
          )}
          <Button variant="secondary" className="w-full justify-center" onClick={onBack}>Back to sign in</Button>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4" noValidate>
          <label className="block text-xs font-medium text-text-muted">
            E-mail
            <input type="email" name="email" autoComplete="username" required value={email}
                   aria-invalid={fieldError ? true : undefined} aria-describedby={fieldError ? "forgot-email-error" : undefined}
                   onChange={(e) => { setEmail(e.target.value); setFieldError(null); }} className={publicInputClass} />
          </label>
          {fieldError && <p id="forgot-email-error" role="alert" className="text-[11px] text-critical-fg">{fieldError}</p>}
          {error && <FormAlert>{error}</FormAlert>}
          <Button type="submit" variant="primary" className="w-full justify-center" disabled={busy || !email}
                  icon={<Mail className="h-4 w-4" aria-hidden="true" />}>
            {busy ? "Sending…" : "Send reset link"}
          </Button>
        </form>
      )}
    </PublicCard>
  );
}
