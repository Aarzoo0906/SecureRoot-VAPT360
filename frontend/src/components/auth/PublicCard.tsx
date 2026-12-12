/** The centred card used by the public account pages (sign-in, password reset, invitations). */
import { ArrowLeft } from "lucide-react";
import type { ReactNode } from "react";
import { BrandLogo } from "../ui/BrandLogo";

export const publicInputClass =
  "mt-1 w-full rounded-lg border border-border bg-surface-card px-3 py-2 text-sm text-text-main focus:border-primary focus:outline-none aria-[invalid=true]:border-critical";

export function PublicCard({ title, subtitle, onBack, backLabel = "Back to sign in", children }:
  { title: string; subtitle: string; onBack?: () => void; backLabel?: string; children: ReactNode }) {
  return (
    <main className="relative isolate flex min-h-screen items-center justify-center overflow-hidden bg-surface-base px-4 py-10">
      <div className="animate-rise w-full max-w-md rounded-card border border-border bg-surface-card p-6 shadow-card">
        {onBack && (
          <button type="button" onClick={onBack} className="mb-4 inline-flex items-center gap-1 text-xs text-text-muted hover:text-text-main">
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> {backLabel}
          </button>
        )}
        <BrandLogo tone="light" className="mb-5 h-10" />
        <div className="mb-6 flex items-center gap-3">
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
    ? "border-critical/30 bg-critical/10 text-critical-fg"
    : "border-success/30 bg-success/10 text-success-fg";
  return <p role={tone === "error" ? "alert" : "status"} className={`rounded-lg border px-3 py-2 text-xs ${cls}`}>{children}</p>;
}
