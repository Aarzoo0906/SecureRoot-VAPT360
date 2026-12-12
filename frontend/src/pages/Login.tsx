import { ArrowLeft, LockKeyhole } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "../components/ui/Button";
import { useAuth } from "../hooks/useAuth";
import { useResource } from "../hooks/useResource";
import { ApiError } from "../services/api";
import { getRegistrationStatus } from "../services/auth";
import { BrandLogo } from "../components/ui/BrandLogo";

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

/** Statements about what the platform does today (see the landing page's controls section); no claims beyond that. */
const LOGIN_POINTS: [string, string][] = [
  ["One record", "Assets, authorised scope, scans, findings and reports in one place"],
  ["Scope enforced", "Assessments run only against targets with an approved authorisation"],
  ["Audited", "Sign-ins, status changes and reports are written to an append-only log"],
];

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
    <main className="grid min-h-screen bg-surface-base lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
      {/* Brand panel: desktop only; the form stands alone on small screens. */}
      <aside className="on-navy hidden flex-col justify-between bg-surface-sidebar px-12 py-10 lg:flex" aria-label="About AutoInspect">
        <BrandLogo tone="navy" className="h-12 self-start" />
        <div>
          <p className="text-3xl font-semibold leading-tight tracking-tight text-text-main">
            See every vulnerability.<br /><span className="text-secondary">Secure every asset.</span>
          </p>
          <ul className="mt-8 space-y-4 text-sm text-text-muted">
            {LOGIN_POINTS.map(([title, text]) => (
              <li key={title} className="flex gap-3">
                <span className="mt-1.5 h-2 w-2 shrink-0 rounded-sm bg-secondary" aria-hidden="true" />
                <span><span className="font-semibold text-text-main">{title}.</span> {text}</span>
              </li>
            ))}
          </ul>
        </div>
        <p className="text-xs text-text-dim">SecureRoot Risk Advisory LLP · Authorised use only. Activity is recorded in the audit log.</p>
      </aside>
      <div className="flex items-center justify-center px-4 py-10">
      <div className="animate-rise w-full max-w-sm rounded-card border border-border bg-surface-card p-7 shadow-card">
        {onBack && (
          <button type="button" onClick={onBack} className="mb-4 inline-flex items-center gap-1 text-xs text-text-muted hover:text-text-main">
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to site
          </button>
        )}
        <BrandLogo tone="light" className="mb-6 h-10 lg:hidden" />
        <div className="mb-6">
          <h1 className="text-xl font-semibold tracking-tight text-text-main">Sign in</h1>
          <p className="mt-1 text-sm text-text-muted">Use your AutoInspect account to continue.</p>
        </div>

        {sessionMessage && (
          <p role="status" className="mb-4 rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-xs text-warning-fg">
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
              className="mt-1 w-full rounded-lg border border-border-strong bg-surface-card px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none"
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
              className="mt-1 w-full rounded-lg border border-border-strong bg-surface-card px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none"
            />
          </div>
          {error && (
            <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">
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
      </div>
    </main>
  );
}
