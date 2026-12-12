/**
 * Hero illustration: a product card showing a subway-map style attack path
 * (entry point, technique stops along curved lines, an objective), a row of
 * severity tiles and a short findings list. Drawn in SVG/HTML with theme
 * tokens so it follows the navy scope it sits in, and animated only with the
 * CSS utilities from index.css (all disabled under prefers-reduced-motion).
 * Marked decorative; the headline carries the meaning. Nothing in it is data.
 */
import { Crosshair, EyeOff, FileSearch, Route, ShieldCheck, type LucideIcon } from "lucide-react";
import { useTilt } from "../../hooks/useScrollEffects";

/** Map geometry lives in a 480 x 200 viewBox; labels are placed in percent of it. */
const MAIN_PATH = "M36 156 H130 C160 156 160 100 190 100 H280 C310 100 310 48 340 48 H436";
const BRANCH_PATH = "M235 100 C265 100 265 156 295 156 H400";
const STOPS = [
  { x: 100, y: 156 },
  { x: 235, y: 100 },
  { x: 370, y: 48 },
];
const BRANCH_STOPS = [{ x: 330, y: 156 }];

const MID_LABEL = "hidden -translate-x-1/2 text-text-dim sm:block";
const LABELS: { text: string; style: React.CSSProperties; cls: string }[] = [
  { text: "Entry point", style: { left: "2%", top: "91%" }, cls: "text-text-dim" },
  { text: "Recon", style: { left: "20.8%", top: "66%" }, cls: MID_LABEL },
  { text: "Initial access", style: { left: "49%", top: "38%" }, cls: MID_LABEL },
  { text: "Escalation", style: { left: "77%", top: "36%" }, cls: MID_LABEL },
  { text: "Objective", style: { right: "2%", top: "9%" }, cls: "text-secondary-fg" },
];

const SEVERITY_TILES = [
  { label: "Critical", dot: "bg-critical", bar: "w-1/4" },
  { label: "High", dot: "bg-high", bar: "w-2/5" },
  { label: "Medium", dot: "bg-medium", bar: "w-3/4" },
  { label: "Low", dot: "bg-low", bar: "w-1/2" },
];

const FINDING_ROWS: { Icon: LucideIcon; dot: string; label: string; line: string }[] = [
  { Icon: FileSearch, dot: "bg-high", label: "High", line: "w-3/4" },
  { Icon: EyeOff, dot: "bg-medium", label: "Medium", line: "w-1/2" },
];

export function HeroVisual() {
  const tilt = useTilt(5);
  return (
    <div className="perspective-1200 relative mx-auto w-full max-w-[520px]" aria-hidden="true">
      <div {...tilt} className={`${tilt.className} preserve-3d relative`}>
        {/* Back plate, offset to give the card some depth */}
        <div className="absolute inset-x-6 -bottom-3 top-6 rounded-2xl border border-border bg-surface-raised/60" />

        <div className="relative overflow-hidden rounded-2xl border border-border-strong bg-surface-card p-3 shadow-card sm:p-4">
          <span className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-primary via-secondary to-primary" />

          {/* Card header */}
          <div className="flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary ring-1 ring-inset ring-primary/30">
                <Route className="h-4 w-4" />
              </span>
              <span className="truncate text-xs font-semibold text-text-main">Attack path</span>
            </div>
            <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-success/40 bg-success/10 px-2 py-0.5 text-[10px] font-medium text-success-fg">
              <ShieldCheck className="h-3 w-3" /> Scope approved
            </span>
          </div>

          {/* Subway-map attack path */}
          <div className="relative mt-3 overflow-hidden rounded-xl border border-border bg-surface-base">
            <div className="animate-scan pointer-events-none absolute inset-x-0 top-0 h-full bg-gradient-to-b from-transparent via-secondary/10 to-transparent" />
            <svg viewBox="0 0 480 200" className="relative block h-auto w-full">
              <defs>
                <pattern id="hv-dots" width="24" height="24" patternUnits="userSpaceOnUse">
                  <circle cx="2" cy="2" r="1" fill="var(--color-border-strong)" />
                </pattern>
                <linearGradient id="hv-route" gradientUnits="userSpaceOnUse" x1="36" y1="0" x2="436" y2="0">
                  <stop offset="0" style={{ stopColor: "var(--color-primary)" }} />
                  <stop offset="1" style={{ stopColor: "var(--color-secondary)" }} />
                </linearGradient>
              </defs>
              <rect width="480" height="200" fill="url(#hv-dots)" opacity="0.7" />

              {/* A branch that was tried and went nowhere */}
              <path d={BRANCH_PATH} fill="none" stroke="var(--color-border-strong)" strokeWidth="4" strokeLinecap="round" />
              {BRANCH_STOPS.map((s) => (
                <circle key={s.x} cx={s.x} cy={s.y} r="5" fill="var(--color-surface-card)" stroke="var(--color-border-strong)" strokeWidth="2" />
              ))}
              <circle cx="400" cy="156" r="8" fill="var(--color-surface-card)" stroke="var(--color-border-strong)" strokeWidth="2" />
              <path d="M396.5 152.5 l7 7 M403.5 152.5 l-7 7" fill="none" stroke="var(--color-text-dim)" strokeWidth="1.5" strokeLinecap="round" />

              {/* The traced path, with a travelling dash on top */}
              <path d={MAIN_PATH} fill="none" stroke="url(#hv-route)" strokeWidth="5" strokeLinecap="round" />
              <path d={MAIN_PATH} fill="none" stroke="var(--color-text-main)" strokeOpacity="0.75" strokeWidth="1.5" strokeLinecap="round"
                    strokeDasharray="6 18" className="animate-dash" />

              {/* Technique stops */}
              {STOPS.map((s, i) => (
                <g key={s.x}>
                  <circle cx={s.x} cy={s.y} r="7" fill="var(--color-surface-card)" stroke="var(--color-text-main)" strokeWidth="2.5" />
                  <circle cx={s.x} cy={s.y} r="2.5" fill="var(--color-secondary)" className="animate-pulse-soft" style={{ animationDelay: `${i * 0.5}s` }} />
                </g>
              ))}

              {/* Entry point */}
              <circle cx="36" cy="156" r="11" fill="var(--color-surface-card)" stroke="var(--color-primary)" strokeWidth="2.5" />
              <path d="M32.5 151 l6 5 l-6 5z" fill="var(--color-primary)" />

              {/* Objective */}
              {[0, 1.8].map((delay) => (
                <circle key={delay} cx="436" cy="48" r="16" fill="none" stroke="var(--color-secondary)" strokeWidth="1.5"
                        className="animate-ring" style={{ transformOrigin: "436px 48px", animationDelay: `${delay}s` }} />
              ))}
              <circle cx="436" cy="48" r="13" fill="var(--color-surface-card)" stroke="var(--color-secondary)" strokeWidth="2.5" />
              <circle cx="436" cy="48" r="7" fill="none" stroke="var(--color-secondary)" strokeWidth="1.5" />
              <circle cx="436" cy="48" r="2.5" fill="var(--color-secondary)" />
            </svg>

            {/* Stop labels (HTML so the text stays crisp); only the two ends show on small screens */}
            {LABELS.map((l) => (
              <span key={l.text} style={l.style}
                    className={`absolute -translate-y-1/2 whitespace-nowrap text-[9px] font-medium uppercase tracking-wider sm:text-[10px] ${l.cls}`}>
                {l.text}
              </span>
            ))}
          </div>

          {/* Severity tiles */}
          <div className="mt-3 grid grid-cols-4 gap-2">
            {SEVERITY_TILES.map((s) => (
              <div key={s.label} className="min-w-0 rounded-lg border border-border bg-surface-base p-2">
                <p className="flex items-center gap-1.5 text-[10px] text-text-muted">
                  <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${s.dot}`} />
                  <span className="truncate">{s.label}</span>
                </p>
                <span className="mt-2 block h-1.5 overflow-hidden rounded-full bg-surface-raised">
                  <span className={`block h-full rounded-full ${s.dot} ${s.bar}`} />
                </span>
              </div>
            ))}
          </div>

          {/* Findings list (placeholder lines, no text to read as data) */}
          <ul className="mt-2 space-y-2">
            {FINDING_ROWS.map((r) => (
              <li key={r.label} className="flex items-center gap-2.5 rounded-lg border border-border bg-surface-base px-2.5 py-2">
                <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-surface-raised text-primary-fg">
                  <r.Icon className="h-3.5 w-3.5" />
                </span>
                <span className="min-w-0 flex-1 space-y-1.5">
                  <span className={`block h-1.5 rounded-full bg-border-strong ${r.line}`} />
                  <span className="block h-1.5 w-1/3 rounded-full bg-surface-raised" />
                </span>
                <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-border-strong px-2 py-0.5 text-[10px] text-text-muted">
                  <span className={`h-1.5 w-1.5 rounded-full ${r.dot}`} />{r.label}
                </span>
              </li>
            ))}
          </ul>
        </div>

        {/* Floating chips (hidden on small screens so nothing pokes outside the column) */}
        <div className="animate-float absolute -top-4 left-24 hidden items-center gap-1.5 rounded-md border border-secondary/40 bg-surface-raised px-2 py-1 text-[10px] font-medium text-secondary-fg shadow-card sm:flex" style={{ animationDelay: "0.6s" }}>
          <Crosshair className="h-3 w-3" /> Path traced
        </div>
        <div className="animate-float-slow absolute -bottom-4 right-6 hidden items-center gap-1.5 rounded-md border border-border-strong bg-surface-raised px-2 py-1 text-[10px] font-medium text-text-muted shadow-card sm:flex" style={{ animationDelay: "1.4s" }}>
          <EyeOff className="h-3 w-3 text-primary-fg" /> Evidence redacted
        </div>
      </div>
      <p className="mt-5 text-right text-[10px] text-text-dim">Illustration</p>
    </div>
  );
}
