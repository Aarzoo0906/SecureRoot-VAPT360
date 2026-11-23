import { ArrowLeft, LockKeyhole, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "../components/ui/Button";
import { useAuth } from "../hooks/useAuth";
import { useResource } from "../hooks/useResource";
import { ApiError } from "../services/api";
import { getRegistrationStatus } from "../services/auth";

interface LoginPageProps {
  /** Return to the public landing page. */
  onBack?: () => void;
  /** Called after a successful sign-in (the shell decides where to go). */
  onSignedIn?: () => void;
  /** Open the self-registration page (shown only while sign-up is open). */
  onRegister?: () => void;
  /** Open #/forgot-password. */
  onForgotPassword?: () => void;
}

export function LoginPage({ onBack, onSignedIn, onRegister, onForgotPassword }: LoginPageProps = {}) {
  const { login, sessionMessage } = useAuth();
  const registration = useResource("registration-status", (signal) => getRegistrationStatus(signal), { enabled: !!onRegister });
  const canRegister = !!onRegister && registration.state.kind === "ready" && registration.state.data.enabled;
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(email.trim(), password);
      onSignedIn?.();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setError("Invalid e-mail address or password.");
      else if (err instanceof ApiError && err.status === 403) {
        setError(err.detail === "Organisation is suspended" ? "Your organisation is suspended. Contact the platform operator." : "This account is inactive.");
      } else if (err instanceof ApiError && err.status === 429) setError("Too many sign-in attempts. Wait a few minutes and try again.");
      else setError(err instanceof ApiError ? err.message : "Sign-in failed.");
    } finally {
      setBusy(false);
      setPassword("");
    }
  };

  return (
    <main className="relative isolate flex min-h-screen items-center justify-center overflow-hidden bg-surface-base px-4 py-10">
      <div className="bg-grid mask-fade-b absolute inset-0 -z-10" aria-hidden="true" />
      <div className="absolute -top-32 left-1/2 -z-10 h-[30rem] w-[40rem] -translate-x-1/2 rounded-full bg-[radial-gradient(closest-side,rgb(59_130_246/0.18),transparent)] blur-3xl" aria-hidden="true" />
      <div className="animate-rise w-full max-w-sm rounded-card border border-border bg-surface-card/90 p-6 shadow-card backdrop-blur">
        {onBack && (
          <button type="button" onClick={onBack} className="mb-4 inline-flex items-center gap-1 text-xs text-text-muted hover:text-text-main">
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to site
          </button>
        )}
        <div className="mb-6 flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/15 text-primary">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
          </span>
          <div>
            <h1 className="text-base font-semibold text-text-main">SecureRoot VAPT360</h1>
            <p className="text-xs text-text-muted">Sign in to continue</p>
          </div>
        </div>

        {sessionMessage && (
          <p role="status" className="mb-4 rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-xs text-amber-200">
            {sessionMessage}
          </p>
        )}

        <form onSubmit={submit} className="space-y-4" noValidate>
          <label className="block text-xs font-medium text-text-muted">
            E-mail
            <input
              type="email"
              name="email"
              autoComplete="username"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="mt-1 w-full rounded-lg border border-border bg-surface-base px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none"
            />
          </label>
          <div className="flex items-center justify-between">
            <label htmlFor="login-password" className="block text-xs font-medium text-text-muted">Password</label>
            {onForgotPassword && (
              <button type="button" onClick={onForgotPassword} className="text-[11px] font-medium text-primary hover:underline">
                Forgot password?
              </button>
            )}
          </div>
          <div className="-mt-3">
            <input
              id="login-password"
              type="password"
              name="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1 w-full rounded-lg border border-border bg-surface-base px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none"
            />
          </div>
          {error && (
            <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-red-300">
              {error}
            </p>
          )}
          <Button type="submit" variant="primary" className="w-full justify-center" disabled={busy || !email || !password}
                  icon={<LockKeyhole className="h-4 w-4" aria-hidden="true" />}>
            {busy ? "Signing in…" : "Sign in"}
          </Button>
        </form>
        <p className="mt-4 text-[11px] text-text-dim">
          Sessions renew automatically while you work and end when you sign out.{canRegister ? "" : " Accounts are created by an administrator."}
        </p>
        {canRegister && (
          <p className="mt-2 text-xs text-text-muted">
            No account yet?{" "}
            <button type="button" onClick={onRegister} className="font-medium text-primary hover:underline">Create one</button>
          </p>
        )}
      </div>
    </main>
  );
}
