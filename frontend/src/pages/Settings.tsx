/**
 * Settings: the signed-in account, password change, session and live
 * system status. Everything shown is read from the API; nothing is assumed.
 */
import { KeyRound, LogOut, ServerCog, UserRound } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { useAuth } from "../hooks/useAuth";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import { API_BASE_URL, ApiError, checkBackendHealth } from "../services/api";
import { changePassword, getRegistrationStatus } from "../services/auth";
import { getWorkerStatus } from "../services/workers";
import { formatDateTime } from "../utils/findings";
import { roleLabel, type AccountRole } from "../utils/roles";
import { passwordRuleError } from "../utils/registration";
import { WORKER_MESSAGES } from "../utils/workerStatus";

const inputClass = "mt-1 w-full rounded-lg border border-border bg-surface-base px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none";
const roleText: Record<AccountRole, string> = {
  super_admin: "Super Admin: operates the platform (organisations, system health); has no access to organisation data.",
  admin: "Organisation Admin: manages your organisation's users, invitations, clients, projects, assets and authorizations; reaches every project.",
  analyst: "Security Analyst: assesses and manages findings in the projects you are a member of.",
  viewer: "Viewer: reads findings and reports of the projects you are a member of.",
};

function Section({ icon: Icon, title, children }: { icon: typeof UserRound; title: string; children: React.ReactNode }) {
  return (
    <Card className="p-5">
      <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold text-text-main">
        <Icon className="h-4 w-4 text-text-dim" aria-hidden="true" /> {title}
      </h3>
      {children}
    </Card>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 border-b border-border py-2 text-xs last:border-0 sm:flex-row sm:items-center sm:justify-between">
      <dt className="text-text-muted">{label}</dt>
      <dd className="text-text-main sm:text-right">{value}</dd>
    </div>
  );
}

function PasswordForm() {
  const toast = useToast();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const rule = passwordRuleError(next);
    if (!current) return setError("Enter your current password.");
    if (rule) return setError(rule);
    if (next !== confirm) return setError("The new passwords do not match.");
    setError(null);
    setBusy(true);
    try {
      await changePassword(current, next);
      toast.success("Password changed", "Every other session was signed out; this one continues.");
      setCurrent(""); setNext(""); setConfirm("");
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) setError("Too many attempts. Wait a few minutes and try again.");
      else setError(err instanceof ApiError ? err.message : "The password could not be changed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-3" noValidate>
      <label className="block text-xs font-medium text-text-muted">Current password
        <input type="password" name="current_password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} className={inputClass} />
      </label>
      <label className="block text-xs font-medium text-text-muted">New password
        <input type="password" name="new_password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} className={inputClass} />
      </label>
      <label className="block text-xs font-medium text-text-muted">Confirm new password
        <input type="password" name="confirm_password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} className={inputClass} />
      </label>
      {error && <p role="alert" className="rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">{error}</p>}
      <p className="text-[11px] text-text-dim">At least 12 characters; not only lower-case letters; no leading or trailing spaces.</p>
      <Button type="submit" variant="primary" size="sm" disabled={busy} icon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}>
        {busy ? "Changing…" : "Change password"}
      </Button>
    </form>
  );
}

export function SettingsPage() {
  const { user, logout } = useAuth();
  const health = useResource("settings-health", (signal) => checkBackendHealth(signal));
  const worker = useResource("settings-worker", (signal) => getWorkerStatus(signal));
  const registration = useResource("registration-status", (signal) => getRegistrationStatus(signal));

  const status = (state: { kind: string; message?: string }, ok: React.ReactNode) =>
    state.kind === "ready" ? ok : state.kind === "error" ? <span className="text-critical-fg">unavailable</span> : <span className="text-text-dim">checking…</span>;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-text-main">Settings</h2>
        <p className="mt-1 text-sm text-text-muted">Your account, password, session and the platform's live status.</p>
      </div>
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Section icon={UserRound} title="Account">
          <dl>
            <Row label="Name" value={user?.full_name ?? "—"} />
            <Row label="E-mail" value={user?.email ?? "—"} />
            <Row label="Role" value={roleLabel(user?.role)} />
            <Row label="Status" value={user?.is_active ? "Active" : "Inactive"} />
          </dl>
          {user && <p className="mt-3 text-[11px] text-text-dim">{roleText[user.role] ?? ""}{user.role === "super_admin" ? "" : " Roles and project access are changed by your Organisation Admin."}</p>}
        </Section>

        <Section icon={KeyRound} title="Change password">
          <PasswordForm />
        </Section>

        <Section icon={LogOut} title="Session">
          <p className="text-xs text-text-muted">
            The access token lasts 15 minutes and is kept in memory only; it is renewed automatically through a secure, script-inaccessible session cookie while you work. Signing out ends the session on the server.
          </p>
          <Button className="mt-4" variant="secondary" size="sm" onClick={logout} icon={<LogOut className="h-3.5 w-3.5" aria-hidden="true" />}>Sign out</Button>
        </Section>

        <Section icon={ServerCog} title="System status">
          <dl>
            <Row label="API" value={status(health.state, health.data ? `${health.data.status} (${API_BASE_URL})` : null)} />
            <Row label="Background worker" value={status(worker.state, worker.data ? WORKER_MESSAGES[worker.data.status] : null)} />
            <Row label="Last worker heartbeat" value={status(worker.state, formatDateTime(worker.data?.last_heartbeat_at ?? null))} />
            <Row label="Self-registration" value={status(registration.state, registration.data?.enabled ? "Open" : "Closed (accounts created by an administrator)")} />
          </dl>
        </Section>
      </div>
    </div>
  );
}
