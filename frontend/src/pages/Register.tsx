/**
 * Self-registration (#/register). Asks the server first whether sign-up is
 * open (GET /auth/registration). When it is, the form validates locally
 * with the server's rules, creates the account, then signs in. A new
 * account sees no project until an administrator adds it as a member; the
 * page says so instead of implying immediate access.
 */
import { ArrowLeft, ShieldCheck, UserPlus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "../components/ui/Button";
import { useAuth } from "../hooks/useAuth";
import { useResource } from "../hooks/useResource";
import { ApiError } from "../services/api";
import { getRegistrationStatus, registerAccount } from "../services/auth";
import {
  passwordStrength, registrationErrorMessage, validateRegistration,
  type RegistrationErrors, type RegistrationInput,
} from "../utils/registration";

interface RegisterPageProps {
  onBack?: () => void;
  onSignIn: () => void;
  onRegistered?: () => void;
}

const inputClass = "mt-1 w-full rounded-lg border border-border bg-surface-base px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none";
const strengthClass = { weak: "text-red-300", fair: "text-amber-200", strong: "text-emerald-300" } as const;

export function RegisterPage({ onBack, onSignIn, onRegistered }: RegisterPageProps) {
  const { login } = useAuth();
  const status = useResource("registration-status", (signal) => getRegistrationStatus(signal));
  const [form, setForm] = useState<RegistrationInput>({ fullName: "", email: "", password: "", confirm: "" });
  const [errors, setErrors] = useState<RegistrationErrors>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const set = (key: keyof RegistrationInput) => (e: React.ChangeEvent<HTMLInputElement>) => {
    setForm((f) => ({ ...f, [key]: e.target.value }));
    setErrors((prev) => ({ ...prev, [key]: undefined }));
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setServerError(null);
    const found = validateRegistration(form);
    setErrors(found);
    if (Object.keys(found).length) return;
    setBusy(true);
    try {
      await registerAccount(form.email.trim(), form.fullName.trim(), form.password);
      await login(form.email.trim(), form.password);
      onRegistered?.();
    } catch (err) {
      if (err instanceof ApiError && err.status !== null) {
        setServerError(registrationErrorMessage(err.status, err.detail ?? undefined));
      } else {
        setServerError("The server could not be reached. Check that the API is running and try again.");
      }
    } finally {
      setBusy(false);
      setForm((f) => ({ ...f, password: "", confirm: "" }));
    }
  };

  const strength = form.password ? passwordStrength(form.password) : null;
  const field = (key: keyof RegistrationInput, label: string, type: string, autoComplete: string) => (
    <label className="block text-xs font-medium text-text-muted">
      {label}
      <input type={type} name={key} autoComplete={autoComplete} required value={form[key]} onChange={set(key)}
             aria-invalid={errors[key] ? true : undefined} aria-describedby={errors[key] ? `${key}-error` : undefined}
             className={inputClass} />
      {errors[key] && <span id={`${key}-error`} className="mt-1 block text-[11px] text-red-300">{errors[key]}</span>}
    </label>
  );

  return (
    <main className="relative isolate flex min-h-screen items-center justify-center overflow-hidden bg-surface-base px-4 py-10">
      <div className="bg-grid mask-fade-b absolute inset-0 -z-10" aria-hidden="true" />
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
            <h1 className="text-base font-semibold text-text-main">Create your account</h1>
            <p className="text-xs text-text-muted">SecureRoot VAPT360</p>
          </div>
        </div>

        {status.state.kind === "loading" && <p role="status" className="text-xs text-text-muted">Checking whether sign-up is open…</p>}
        {status.state.kind === "error" && (
          <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-red-300">
            The server could not be reached, so sign-up is unavailable right now.
          </p>
        )}
        {status.state.kind === "ready" && !status.state.data.enabled && (
          <div role="status" className="space-y-3 text-xs text-text-muted">
            <p className="rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-amber-200">
              Accounts are created by invitation. Ask your organisation's administrator to invite you, then use the link in the invitation.
            </p>
            <Button variant="secondary" className="w-full justify-center" onClick={onSignIn}>Go to sign in</Button>
          </div>
        )}
        {status.state.kind === "ready" && status.state.data.enabled && (
          <form onSubmit={submit} className="space-y-4" noValidate>
            {field("fullName", "Full name", "text", "name")}
            {field("email", "E-mail", "email", "username")}
            {field("password", "Password", "password", "new-password")}
            {strength && !errors.password && (
              <p className={`-mt-2 text-[11px] ${strengthClass[strength]}`}>Strength: {strength}. At least 12 characters; mix cases, digits and symbols.</p>
            )}
            {field("confirm", "Confirm password", "password", "new-password")}
            {serverError && (
              <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-red-300">{serverError}</p>
            )}
            <Button type="submit" variant="primary" className="w-full justify-center" disabled={busy}
                    icon={<UserPlus className="h-4 w-4" aria-hidden="true" />}>
              {busy ? "Creating account…" : "Create account"}
            </Button>
            <p className="text-[11px] text-text-dim">
              New accounts start without project access; an administrator assigns you to projects.
            </p>
          </form>
        )}
        <p className="mt-4 text-xs text-text-muted">
          Already have an account?{" "}
          <button type="button" onClick={onSignIn} className="font-medium text-primary hover:underline">Sign in</button>
        </p>
      </div>
    </main>
  );
}
