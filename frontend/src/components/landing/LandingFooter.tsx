import type { MouseEvent } from "react";
import { securityModules } from "../../data/demoData";
import { LANDING_SECTIONS } from "./sections";
import { BrandLogo } from "../ui/BrandLogo";

const VERSION = "v0.1.0 (development)";

export function LandingFooter({ onSignIn }: { onSignIn: () => void }) {
  const jump = (id: string) => (e: MouseEvent<HTMLAnchorElement>) => {
    e.preventDefault();
    document.getElementById(id)?.scrollIntoView({ block: "start" });
  };
  return (
    <footer className="on-navy border-t border-border bg-surface-sidebar">
      <div className="mx-auto grid max-w-7xl gap-10 px-4 py-14 sm:px-6 md:grid-cols-2 lg:grid-cols-4 lg:px-8">
        <div className="lg:col-span-2">
          <BrandLogo tone="navy" className="h-10" />
          <p className="mt-4 max-w-md text-sm leading-relaxed text-text-muted">
            An internal platform of SecureRoot Risk Advisory LLP for managing clients, projects, assets, authorized
            security assessments, findings and reporting from a single, auditable record.
          </p>
        </div>
        <nav aria-labelledby="footer-platform">
          <h2 id="footer-platform" className="text-xs font-semibold uppercase tracking-wider text-text-dim">Platform</h2>
          <ul className="mt-3 space-y-2 text-sm">
            {LANDING_SECTIONS.map((s) => (
              <li key={s.id}><a href={`#${s.id}`} onClick={jump(s.id)} className="text-text-muted hover:text-text-main">{s.label}</a></li>
            ))}
            <li><button type="button" onClick={onSignIn} className="text-text-muted hover:text-text-main">Login</button></li>
          </ul>
        </nav>
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-wider text-text-dim">Security modules</h2>
          <ul className="mt-3 space-y-2 text-sm">
            {securityModules.map((m) => (
              <li key={m.key} className="flex items-center justify-between gap-3 text-text-muted">
                <span>{m.name}</span><span className="text-[11px] text-text-dim">{m.status}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
      <div className="border-t border-border">
        <div className="mx-auto flex max-w-7xl flex-col gap-2 px-4 py-4 text-[11px] text-text-dim sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
          <p>© {new Date().getFullYear()} SecureRoot Risk Advisory LLP. Internal platform.</p>
          <p>AutoInspect by SecureRoot {VERSION}</p>
        </div>
      </div>
    </footer>
  );
}
