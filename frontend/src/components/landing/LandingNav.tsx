import { ArrowRight, Menu, ShieldCheck, X } from "lucide-react";
import { useEffect, useState, type MouseEvent } from "react";
import { useActiveSection, useScrolled } from "../../hooks/useScrollEffects";
import { Button } from "../ui/Button";
import { LANDING_SECTIONS } from "./sections";

interface LandingNavProps {
  signedIn: boolean;
  onSignIn: () => void;
  onGetStarted?: () => void;
  onEnterApp: () => void;
}

/**
 * Sticky, blurred navigation. Section links are in-page anchors (so they are
 * real links and work without JS); the active one follows the scroll
 * position. The mobile menu is a disclosure that closes on selection or Escape.
 */
export function LandingNav({ signedIn, onSignIn, onGetStarted, onEnterApp }: LandingNavProps) {
  // Sign-up is invitation-only (2026-11-26): "Get Started" leads to sign-in, never to a closed form.
  const getStarted = onSignIn ?? onGetStarted;
  const [open, setOpen] = useState(false);
  const scrolled = useScrolled();
  const active = useActiveSection(LANDING_SECTIONS.map((s) => s.id));

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  const jump = (id: string) => (event: MouseEvent<HTMLAnchorElement>) => {
    event.preventDefault();
    document.getElementById(id)?.scrollIntoView({ block: "start" });
    // Keep the app hash (#/) intact: in-page anchors would otherwise rewrite the route.
    setOpen(false);
  };

  return (
    <header className={`fixed inset-x-0 top-0 z-40 transition-colors duration-300 ${scrolled || open ? "border-b border-border/80 bg-surface-base/85 backdrop-blur-md" : "bg-transparent"}`}>
      <nav aria-label="Site" className="mx-auto flex h-16 max-w-7xl items-center gap-4 px-4 sm:px-6 lg:px-8">
        <a href="#/" onClick={jump("home")} className="flex items-center gap-2.5 rounded-lg">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/15 text-primary ring-1 ring-inset ring-primary/40">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </span>
          <span className="leading-tight">
            <span className="block text-sm font-semibold text-text-main">SecureRoot</span>
            <span className="block text-[11px] tracking-wide text-text-muted">VAPT360</span>
          </span>
        </a>

        <ul className="mx-auto hidden items-center gap-1 lg:flex">
          {LANDING_SECTIONS.map((s) => (
            <li key={s.id}>
              <a href={`#${s.id}`} onClick={jump(s.id)} aria-current={active === s.id ? "location" : undefined}
                 className={`relative rounded-lg px-3 py-2 text-sm transition-colors hover:text-text-main ${active === s.id ? "text-text-main" : "text-text-muted"}`}>
                {s.label}
                <span className={`absolute inset-x-3 -bottom-0.5 h-px rounded bg-primary transition-opacity ${active === s.id ? "opacity-100" : "opacity-0"}`} aria-hidden="true" />
              </a>
            </li>
          ))}
        </ul>

        <div className="ml-auto hidden items-center gap-2 lg:flex">
          {signedIn ? (
            <Button variant="primary" size="sm" onClick={onEnterApp} icon={<ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}>Enter VAPT360</Button>
          ) : (
            <>
              <Button variant="ghost" size="sm" onClick={onSignIn}>Sign In</Button>
              <Button variant="primary" size="sm" onClick={getStarted}>Get Started</Button>
            </>
          )}
        </div>

        <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-controls="landing-mobile-menu"
                aria-label={open ? "Close menu" : "Open menu"}
                className="ml-auto rounded-lg p-2 text-text-muted hover:bg-surface-raised hover:text-text-main lg:hidden">
          {open ? <X className="h-5 w-5" aria-hidden="true" /> : <Menu className="h-5 w-5" aria-hidden="true" />}
        </button>
      </nav>

      {/* Mobile menu: height animates via grid rows (transform/opacity friendly, no layout jank on content) */}
      <div id="landing-mobile-menu" className={`grid overflow-hidden transition-[grid-template-rows] duration-300 ease-out lg:hidden ${open ? "grid-rows-[1fr]" : "grid-rows-[0fr]"}`}>
        <div className="min-h-0">
          <ul className="space-y-1 border-t border-border px-4 py-3">
            {LANDING_SECTIONS.map((s) => (
              <li key={s.id}>
                <a href={`#${s.id}`} onClick={jump(s.id)} tabIndex={open ? 0 : -1}
                   className={`block rounded-lg px-3 py-2 text-sm ${active === s.id ? "bg-primary/10 text-text-main" : "text-text-muted hover:bg-surface-raised hover:text-text-main"}`}>
                  {s.label}
                </a>
              </li>
            ))}
            <li className="flex gap-2 pt-2">
              {signedIn ? (
                <Button variant="primary" size="sm" className="flex-1 justify-center" onClick={onEnterApp} tabIndex={open ? 0 : -1}>Enter VAPT360</Button>
              ) : (
                <>
                  <Button variant="secondary" size="sm" className="flex-1 justify-center" onClick={onSignIn} tabIndex={open ? 0 : -1}>Sign In</Button>
                  <Button variant="primary" size="sm" className="flex-1 justify-center" onClick={getStarted} tabIndex={open ? 0 : -1}>Get Started</Button>
                </>
              )}
            </li>
          </ul>
        </div>
      </div>
    </header>
  );
}
