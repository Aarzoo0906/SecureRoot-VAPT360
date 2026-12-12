import { ArrowRight, ArrowUp } from "lucide-react";
import type { MouseEvent } from "react";
import { securityModules } from "../../data/demoData";
import { LANDING_SECTIONS } from "./sections";
import { BrandLogo } from "../ui/BrandLogo";

const VERSION = "v0.1.0 (development)";

const HEADING = "text-xs font-semibold uppercase tracking-[0.18em] text-text-dim";
const LINK = "text-text-muted transition-colors hover:text-secondary";

/** Dot colour for a module's status; anything not integrated stays neutral rather than looking live. */
const statusDot = (status: string) => (status === "Integrated" ? "bg-success" : status === "In Development" ? "bg-primary" : "bg-text-dim");

export function LandingFooter({ onSignIn }: { onSignIn: () => void }) {
  const jump = (id: string) => (e: MouseEvent<HTMLAnchorElement>) => {
    e.preventDefault();
    document.getElementById(id)?.scrollIntoView({ block: "start" });
  };
  return (
    <footer className="on-navy relative bg-surface-sidebar">
      <span className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-secondary to-transparent" aria-hidden="true" />

      {/* Brand row: what the platform is, and the one action a visitor can take. */}
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 pt-14 sm:px-6 md:flex-row md:items-end md:justify-between lg:px-8">
        <div>
          <BrandLogo tone="navy" className="h-11" />
          <p className="mt-4 max-w-xl text-sm leading-relaxed text-text-muted">
            An internal platform of SecureRoot Risk Advisory LLP for managing clients, projects, assets, authorized
            security assessments, findings and reporting from a single, auditable record.
          </p>
        </div>
        <button type="button" onClick={onSignIn}
                className="inline-flex shrink-0 items-center gap-2 self-start rounded-lg border border-border-strong px-4 py-2 text-sm font-medium text-text-main transition-colors hover:border-secondary hover:text-secondary md:self-auto">
          Sign in <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="mx-auto mt-10 grid max-w-7xl gap-10 border-t border-border px-4 py-10 sm:grid-cols-2 sm:px-6 lg:grid-cols-3 lg:px-8">
        <nav aria-labelledby="footer-platform">
          <h2 id="footer-platform" className={HEADING}>Platform</h2>
          <ul className="mt-4 grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
            {LANDING_SECTIONS.map((s) => (
              <li key={s.id}><a href={`#${s.id}`} onClick={jump(s.id)} className={LINK}>{s.label}</a></li>
            ))}
          </ul>
        </nav>
        <div>
          <h2 className={HEADING}>Security modules</h2>
          <ul className="mt-4 space-y-2 text-sm">
            {securityModules.map((m) => (
              <li key={m.key} className="flex items-center justify-between gap-3 text-text-muted">
                <span>{m.name}</span>
                <span className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
                  <span className={`h-1.5 w-1.5 rounded-full ${statusDot(m.status)}`} aria-hidden="true" />{m.status}
                </span>
              </li>
            ))}
          </ul>
        </div>
        <div className="sm:col-span-2 lg:col-span-1">
          <h2 className={HEADING}>Use of this platform</h2>
          <p className="mt-4 text-sm leading-relaxed text-text-muted">
            Authorised use only. Assessments run only against targets with an approved authorisation, and activity is
            recorded in the audit log.
          </p>
        </div>
      </div>

      <div className="border-t border-border">
        <div className="mx-auto flex max-w-7xl flex-col gap-2 px-4 py-4 text-[11px] text-text-dim sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
          <p>© {new Date().getFullYear()} SecureRoot Risk Advisory LLP. Internal platform.</p>
          <p className="flex items-center gap-4">
            <span>AutoInspect by SecureRoot {VERSION}</span>
            <a href="#home" onClick={jump("home")} className="inline-flex items-center gap-1 text-text-muted transition-colors hover:text-secondary">
              Back to top <ArrowUp className="h-3 w-3" aria-hidden="true" />
            </a>
          </p>
        </div>
      </div>
    </footer>
  );
}
