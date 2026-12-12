/**
 * Page frame for every signed-out account page (sign-in, register, password
 * reset, invitation): a navy brand panel on desktop beside the page's card.
 * On small screens the panel is hidden, so each card shows its own logo
 * (`lg:hidden`).
 */
import type { ReactNode } from "react";
import { BrandLogo } from "../ui/BrandLogo";

/** Statements about what the platform does today (see the landing page's controls section); no claims beyond that. */
const BRAND_POINTS: [string, string][] = [
  ["One record", "Assets, authorised scope, scans, findings and reports in one place"],
  ["Scope enforced", "Assessments run only against targets with an approved authorisation"],
  ["Audited", "Sign-ins, status changes and reports are written to an append-only log"],
];

export function AuthShell({ children }: { children: ReactNode }) {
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
            {BRAND_POINTS.map(([title, text]) => (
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

        {children}
      </div>
    </main>
  );
}
