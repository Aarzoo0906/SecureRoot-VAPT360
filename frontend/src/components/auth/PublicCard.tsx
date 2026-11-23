/** The centred card used by the public account pages (sign-in, password reset, invitations). */
import { ArrowLeft, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";

export const publicInputClass =
  "mt-1 w-full rounded-lg border border-border bg-surface-base px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none aria-[invalid=true]:border-critical";

export function PublicCard({ title, subtitle, onBack, backLabel = "Back to sign in", children }:
  { title: string; subtitle: string; onBack?: () => void; backLabel?: string; children: ReactNode }) {
  return (
    <main className="relative isolate flex min-h-screen items-center justify-center overflow-hidden bg-surface-base px-4 py-10">
      <div className="bg-grid mask-fade-b absolute inset-0 -z-10" aria-hidden="true" />
      <div className="animate-rise w-full max-w-md rounded-card border border-border bg-surface-card/90 p-6 shadow-card backdrop-blur">
        {onBack && (
          <button type="button" onClick={onBack} className="mb-4 inline-flex items-center gap-1 text-xs text-text-muted hover:text-text-main">
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> {backLabel}
          </button>
        )}
        <div className="mb-6 flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/15 text-primary">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
          </span>
          <div>
            <h1 className="text-base font-semibold text-text-main">{title}</h1>
            <p className="text-xs text-text-muted">{subtitle}</p>
          </div>
        </div>
        {children}
      </div>
    </main>
  );
}

export function FormAlert({ children, tone = "error" }: { children: ReactNode; tone?: "error" | "success" }) {
  const cls = tone === "error"
    ? "border-critical/30 bg-critical/10 text-red-300"
    : "border-success/30 bg-success/10 text-emerald-300";
  return <p role={tone === "error" ? "alert" : "status"} className={`rounded-lg border px-3 py-2 text-xs ${cls}`}>{children}</p>;
}
