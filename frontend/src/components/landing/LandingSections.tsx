/**
 * Content sections of the public landing page. Copy describes what the
 * platform does today; implementation status comes from the same source the
 * dashboard uses (data/demoData.ts `securityModules`, which mirrors the
 * backend registry). Numbers in visualisations are labelled illustrative.
 */
import {
  ArrowRight, Boxes, ClipboardCheck, Cloud, CloudCog, Eye, FileText, Globe, KeyRound, Layers, ListChecks, Lock,
  Network, Plug, Radar, ScrollText, ShieldAlert, ShieldCheck, Smartphone, Target, UserCheck, type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { securityModules } from "../../data/demoData";
import { useTilt } from "../../hooks/useScrollEffects";
import type { SecurityModule } from "../../types";
import { Button } from "../ui/Button";
import { StatusBadge } from "../ui/StatusBadge";
import { HeroVisual } from "./HeroVisual";

// ---------------------------------------------------------------- shared bits
export function Section({ id, eyebrow, title, intro, children, className = "" }: {
  id: string; eyebrow: string; title: string; intro?: string; children: ReactNode; className?: string;
}) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className={`scroll-mt-20 py-20 sm:py-24 ${className}`}>
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="reveal max-w-2xl">
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-secondary">{eyebrow}</p>
          <h2 id={`${id}-title`} className="mt-3 text-3xl font-semibold tracking-tight text-text-main sm:text-4xl">{title}</h2>
          {intro && <p className="mt-4 text-base leading-relaxed text-text-muted">{intro}</p>}
        </div>
        {children}
      </div>
    </section>
  );
}

function TiltCard({ children, className = "", style }: { children: ReactNode; className?: string; style?: React.CSSProperties }) {
  const tilt = useTilt(4);
  return (
    <div {...tilt} style={style}
         className={`${tilt.className} group relative rounded-card border border-border bg-surface-card/80 p-6 shadow-card transition-[border-color,box-shadow,transform] duration-300 hover:-translate-y-1 hover:border-primary/50 hover:shadow-[0_20px_50px_-20px_rgb(59_130_246/0.35)] ${className}`}>
      <div className="pointer-events-none absolute inset-0 rounded-card bg-[radial-gradient(400px_circle_at_var(--mx,50%)_var(--my,0%),rgb(59_130_246/0.08),transparent_60%)] opacity-0 transition-opacity duration-300 group-hover:opacity-100" />
      {children}
    </div>
  );
}

const IconTile = ({ Icon, tone = "text-primary" }: { Icon: LucideIcon; tone?: string }) => (
  <span className={`inline-flex h-11 w-11 items-center justify-center rounded-xl bg-surface-raised ring-1 ring-inset ring-border-strong transition-transform duration-300 group-hover:-translate-y-0.5 group-hover:scale-105 ${tone}`}>
    <Icon className="h-5 w-5" aria-hidden="true" />
  </span>
);

// ---------------------------------------------------------------- hero
export function Hero({ onExplore, onSignIn, signedIn }: { onExplore: () => void; onSignIn: () => void; signedIn: boolean }) {
  return (
    <section id="home" aria-labelledby="hero-title" className="relative isolate overflow-hidden pt-28 pb-16 sm:pt-36 sm:pb-24">
      {/* Layered background: grid, radial lights, soft violet accent */}
      <div className="bg-grid mask-fade-b absolute inset-0 -z-10" aria-hidden="true" />
      <div className="absolute -top-40 left-1/2 -z-10 h-[40rem] w-[60rem] -translate-x-1/2 rounded-full bg-[radial-gradient(closest-side,rgb(59_130_246/0.22),transparent)] blur-3xl animate-pulse-soft" aria-hidden="true" />
      <div className="absolute right-[-10rem] top-32 -z-10 h-[26rem] w-[26rem] rounded-full bg-[radial-gradient(closest-side,rgb(139_92_246/0.14),transparent)] blur-3xl" aria-hidden="true" />

      <div className="mx-auto grid max-w-7xl items-center gap-12 px-4 sm:px-6 lg:grid-cols-12 lg:px-8">
        <div className="lg:col-span-6">
          <p className="animate-rise inline-flex items-center gap-2 rounded-full border border-border bg-surface-card/70 px-3 py-1 text-xs text-text-muted backdrop-blur">
            <span className="h-1.5 w-1.5 rounded-full bg-success" aria-hidden="true" />
            Internal VAPT management platform · SecureRoot Risk Advisory LLP
          </p>
          <h1 id="hero-title" className="animate-rise mt-6 text-4xl font-semibold leading-[1.05] tracking-tight text-text-main sm:text-5xl lg:text-6xl" style={{ animationDelay: "80ms" }}>
            See Every Vulnerability.<br />
            <span className="bg-gradient-to-r from-primary via-secondary to-violet-400 bg-clip-text text-transparent">Secure Every Asset.</span>
          </h1>
          <p className="animate-rise mt-6 max-w-xl text-base leading-relaxed text-text-muted sm:text-lg" style={{ animationDelay: "160ms" }}>
            An integrated vulnerability assessment and security management platform designed to help security
            teams manage assets, assess exposure, track findings and generate actionable security insights.
          </p>
          <div className="animate-rise mt-8 flex flex-wrap gap-3" style={{ animationDelay: "240ms" }}>
            <Button variant="primary" onClick={onExplore} icon={<ArrowRight className="h-4 w-4" aria-hidden="true" />}>Explore the Platform</Button>
            <Button variant="secondary" onClick={onSignIn}>{signedIn ? "Enter VAPT360" : "Sign In"}</Button>
          </div>
          <dl className="animate-rise mt-10 grid max-w-lg grid-cols-3 gap-4 border-t border-border pt-6 text-sm" style={{ animationDelay: "320ms" }}>
            {[["3", "scanners integrated"], ["6", "security modules"], ["1", "source of truth"]].map(([v, l]) => (
              <div key={l}>
                <dt className="text-xs text-text-dim">{l}</dt>
                <dd className="mt-1 text-2xl font-semibold text-text-main">{v}</dd>
              </div>
            ))}
          </dl>
        </div>
        <div className="animate-rise lg:col-span-6" style={{ animationDelay: "200ms" }}>
          <HeroVisual />
        </div>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- marquee
const CAPABILITIES = ["Nmap", "OWASP ZAP", "Nuclei", "Vulnerability Management", "Asset Inventory", "Security Assessment",
  "Evidence Management", "Risk Tracking", "Scope Validation", "Audit Logging", "Finding Deduplication", "Role-based Access"];

export function Marquee() {
  const items = [...CAPABILITIES, ...CAPABILITIES];
  return (
    <div className="border-y border-border bg-surface-sidebar/60 py-4" aria-label="Supported technologies and capabilities">
      <div className="mask-fade-x overflow-hidden">
        <ul className="animate-marquee flex w-max gap-10 whitespace-nowrap text-sm text-text-muted" aria-hidden="false">
          {items.map((item, i) => (
            <li key={`${item}-${i}`} aria-hidden={i >= CAPABILITIES.length} className="flex items-center gap-3">
              <span className="h-1 w-1 rounded-full bg-secondary" aria-hidden="true" />{item}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- platform overview
const OVERVIEW: { Icon: LucideIcon; title: string; text: string; tone: string }[] = [
  { Icon: Boxes, title: "Asset Management", text: "Clients, projects and typed assets (domains, hosts, ranges, URLs, APIs, apps) in one inventory.", tone: "text-primary" },
  { Icon: Radar, title: "Security Assessment", text: "Authorized, scope-checked scans run by a worker through a controlled egress path.", tone: "text-secondary" },
  { Icon: ShieldAlert, title: "Vulnerability Management", text: "One finding per unique issue per asset, with occurrence history and an analyst-controlled lifecycle.", tone: "text-red-300" },
  { Icon: Target, title: "Risk Prioritization", text: "Normalized severity with scanner provenance, CVSS where available, and correlation across tools.", tone: "text-amber-300" },
  { Icon: Eye, title: "Evidence Management", text: "Redacted, bounded excerpts hashed as stored. Raw requests, responses and secrets never persist.", tone: "text-violet-300" },
  { Icon: FileText, title: "Security Reporting", text: "Dashboards and summaries today; client-ready report generation is a later roadmap phase.", tone: "text-emerald-300" },
];

export function PlatformOverview() {
  return (
    <Section id="platform" eyebrow="Platform" title="One place for the whole assessment lifecycle"
             intro="VAPT360 replaces spreadsheets and scattered scanner output with a single, auditable record of what was tested, what was found and what was decided.">
      <div className="reveal reveal-stagger mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
        {OVERVIEW.map((item, i) => (
          <TiltCard key={item.title} style={{ "--i": i } as React.CSSProperties}>
            <IconTile Icon={item.Icon} tone={item.tone} />
            <h3 className="mt-5 text-base font-semibold text-text-main">{item.title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-text-muted">{item.text}</p>
          </TiltCard>
        ))}
      </div>
    </Section>
  );
}

// ---------------------------------------------------------------- security modules
const MODULE_ICON: Record<SecurityModule["key"], LucideIcon> = {
  web: Globe, api: Plug, mobile: Smartphone, network: Network, "public-cloud": Cloud, "private-cloud": CloudCog,
};
const MODULE_DETAIL: Record<SecurityModule["key"], string> = {
  web: "Passive baseline checks and template-driven HTTP tests of in-scope web applications.",
  api: "Template-based API checks today; OpenAPI import and endpoint inventory are the next step.",
  mobile: "Static analysis of uploaded Android builds; iOS where the toolchain supports it.",
  network: "Host discovery and service enumeration for approved hosts and address ranges.",
  "public-cloud": "Read-only posture review of cloud accounts against established benchmarks.",
  "private-cloud": "Kubernetes posture and virtualisation inventory via supported import workflows.",
};

export function Modules() {
  return (
    <Section id="modules" eyebrow="Security modules" title="Six assessment modules, one workflow"
             intro="Status reflects the backend as it stands: integrated adapters are tested end to end with fake processes; nothing is labelled operational that cannot run today.">
      <div className="reveal reveal-stagger mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
        {securityModules.map((m, i) => {
          const Icon = MODULE_ICON[m.key];
          return (
            <TiltCard key={m.key} style={{ "--i": i } as React.CSSProperties}>
              <div className="flex items-start justify-between gap-3">
                <IconTile Icon={Icon} tone={m.status === "Integrated" ? "text-emerald-300" : m.status === "In Development" ? "text-primary" : "text-text-muted"} />
                <StatusBadge status={m.status} />
              </div>
              <h3 className="mt-5 text-base font-semibold text-text-main">{m.name}</h3>
              <p className="mt-2 text-sm leading-relaxed text-text-muted">{MODULE_DETAIL[m.key]}</p>
              <p className="mt-4 border-t border-border pt-3 text-xs text-text-dim">Tooling: <span className="text-text-muted">{m.tools}</span></p>
            </TiltCard>
          );
        })}
      </div>
    </Section>
  );
}

// ---------------------------------------------------------------- workflow
const STAGES: { Icon: LucideIcon; title: string; text: string }[] = [
  { Icon: UserCheck, title: "Client", text: "The organisation being assessed." },
  { Icon: Layers, title: "Project", text: "An engagement with dates and status." },
  { Icon: Boxes, title: "Asset Inventory", text: "Typed targets registered under the project." },
  { Icon: ClipboardCheck, title: "Authorization & Scope", text: "Written approval, inclusions and exclusions." },
  { Icon: Radar, title: "Security Assessment", text: "Scope-checked scan jobs run by the worker." },
  { Icon: ListChecks, title: "Finding Normalization", text: "Fingerprinted, deduplicated, redacted." },
  { Icon: ShieldAlert, title: "Vulnerability Review", text: "Confirm, fix, accept or dismiss, with history." },
  { Icon: FileText, title: "Security Report", text: "Summaries now; generated reports later." },
];

export function Workflow() {
  return (
    <Section id="workflow" eyebrow="Workflow" title="From client to report, every step recorded"
             intro="Each stage is a real object in the platform with its own audit trail, so a finding can always be traced back to the authorization that allowed the scan.">
      <ol className="reveal reveal-stagger relative mt-12 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {/* Connecting line with a travelling pulse (desktop) */}
        <svg className="pointer-events-none absolute inset-x-6 top-7 hidden h-px lg:block" aria-hidden="true" preserveAspectRatio="none" viewBox="0 0 100 1">
          <line x1="0" y1="0.5" x2="100" y2="0.5" stroke="#273449" strokeWidth="1" vectorEffect="non-scaling-stroke" />
          <line x1="0" y1="0.5" x2="100" y2="0.5" stroke="#3b82f6" strokeWidth="1" strokeDasharray="2 10" className="animate-dash" vectorEffect="non-scaling-stroke" />
        </svg>
        {STAGES.map((s, i) => (
          <li key={s.title} style={{ "--i": i } as React.CSSProperties} className="relative rounded-card border border-border bg-surface-card/80 p-5 transition-colors hover:border-primary/50">
            <div className="flex items-center gap-3">
              <span className="relative flex h-9 w-9 items-center justify-center rounded-full border border-primary/50 bg-surface-base text-primary">
                <s.Icon className="h-4 w-4" aria-hidden="true" />
                {i === 4 && <span className="animate-ring absolute inset-0 rounded-full border border-primary" aria-hidden="true" />}
              </span>
              <span className="text-[11px] font-semibold tracking-wider text-text-dim">0{i + 1}</span>
            </div>
            <h3 className="mt-4 text-sm font-semibold text-text-main">{s.title}</h3>
            <p className="mt-1 text-xs leading-relaxed text-text-muted">{s.text}</p>
          </li>
        ))}
      </ol>
    </Section>
  );
}

// ---------------------------------------------------------------- vulnerability intelligence (illustrative)
const SEVERITIES = [
  { label: "Critical", value: 4, color: "bg-critical", text: "text-red-300" },
  { label: "High", value: 11, color: "bg-high", text: "text-orange-300" },
  { label: "Medium", value: 23, color: "bg-medium", text: "text-amber-300" },
  { label: "Low", value: 17, color: "bg-low", text: "text-blue-300" },
  { label: "Informational", value: 9, color: "bg-info", text: "text-slate-300" },
];
const LIFECYCLE = ["New", "Confirmed", "In Progress", "Resolved", "Accepted Risk", "False Positive"] as const;

export function Intelligence() {
  const max = Math.max(...SEVERITIES.map((s) => s.value));
  return (
    <Section id="capabilities" eyebrow="Vulnerability intelligence" title="Findings you can reason about"
             intro="Every scanner result is normalized to one severity scale with its original label kept, fingerprinted so repeat detections update the same finding, and moved through an explicit lifecycle by analysts.">
      <div className="reveal mt-12 grid gap-6 lg:grid-cols-5">
        <figure className="rounded-card border border-border bg-surface-card/80 p-6 lg:col-span-3">
          <figcaption className="flex items-center justify-between text-xs">
            <span className="font-semibold text-text-main">Active findings by severity</span>
            <span className="rounded-full border border-warning/40 bg-warning/10 px-2 py-0.5 text-amber-200">Illustrative values</span>
          </figcaption>
          <ul className="mt-5 space-y-3" aria-label="Illustrative severity distribution">
            {SEVERITIES.map((s, i) => (
              <li key={s.label} className="grid grid-cols-[7rem_1fr_2rem] items-center gap-3 text-xs">
                <span className={s.text}>{s.label}</span>
                <span className="h-2.5 overflow-hidden rounded-full bg-surface-raised">
                  <span className={`block h-full rounded-full ${s.color} origin-left transition-transform duration-1000 ease-out [.is-visible_&]:scale-x-100 scale-x-0`}
                        style={{ width: `${(s.value / max) * 100}%`, transitionDelay: `${i * 120}ms` }} />
                </span>
                <span className="text-right tabular-nums text-text-muted">{s.value}</span>
              </li>
            ))}
          </ul>
          <p className="mt-4 text-[11px] text-text-dim">Numbers are a design illustration, not customer data. In the application these come from <code className="font-mono">/api/v1/findings/summary</code>.</p>
        </figure>
        <div className="space-y-4 lg:col-span-2">
          <div className="rounded-card border border-border bg-surface-card/80 p-6">
            <h3 className="text-sm font-semibold text-text-main">Lifecycle</h3>
            <ul className="mt-3 flex flex-wrap gap-2">
              {LIFECYCLE.map((s) => <li key={s}><StatusBadge status={s} /></li>)}
            </ul>
            <p className="mt-3 text-xs leading-relaxed text-text-muted">Closing verdicts need a written reason; a resolved finding that reappears is reopened automatically; accepted risk can carry an expiry.</p>
          </div>
          <div className="rounded-card border border-border bg-surface-card/80 p-6">
            <h3 className="text-sm font-semibold text-text-main">Identity</h3>
            <p className="mt-2 text-xs leading-relaxed text-text-muted">A finding is keyed by asset, scanner, rule, normalized location and parameter — so <span className="font-mono text-text-main">?q=1</span> and <span className="font-mono text-text-main">?q=2</span> are one issue, and two parameters are two.</p>
          </div>
        </div>
      </div>
    </Section>
  );
}

// ---------------------------------------------------------------- security & governance
const CONTROLS: { Icon: LucideIcon; title: string; text: string }[] = [
  { Icon: KeyRound, title: "Authentication", text: "Short-lived signed tokens; every API request is authenticated." },
  { Icon: UserCheck, title: "Role-based access", text: "Admin, analyst and viewer roles enforced by the backend." },
  { Icon: ScrollText, title: "Written authorization", text: "Scans require a recorded, approved authorization." },
  { Icon: Target, title: "Scope validation", text: "Targets are checked against approved scope before and during execution." },
  { Icon: Lock, title: "Exclusion enforcement", text: "Excluded hosts and paths block a job rather than being skipped silently." },
  { Icon: ListChecks, title: "Audit logging", text: "Claims, executions, ingestions and status changes are recorded." },
  { Icon: Eye, title: "Evidence redaction", text: "Tokens, cookies, keys and credentials are stripped before storage." },
  { Icon: ShieldCheck, title: "Controlled scanner execution", text: "Scanners run in containers behind an allow-listed egress proxy." },
];

export function Governance() {
  return (
    <Section id="about" eyebrow="Security & governance" title="Built to test carefully"
             intro="These are the controls implemented in the platform today. VAPT360 makes no compliance certification claims.">
      <div className="mt-12 grid items-start gap-10 lg:grid-cols-12">
        <div className="reveal relative mx-auto w-full max-w-sm lg:col-span-5" aria-hidden="true">
          <div className="absolute inset-0 rounded-full bg-[radial-gradient(closest-side,rgb(16_185_129/0.18),transparent)] blur-2xl" />
          <svg viewBox="0 0 320 320" className="relative w-full">
            <circle cx="160" cy="160" r="140" fill="none" stroke="#273449" strokeDasharray="3 9" className="animate-spin-slower" style={{ transformOrigin: "160px 160px" }} />
            <circle cx="160" cy="160" r="112" fill="none" stroke="#1e293b" />
            <path d="M160 70 l70 28 v56 c0 44 -30 78 -70 94 c-40 -16 -70 -50 -70 -94 v-56z" fill="#0f172a" stroke="#10b981" strokeWidth="1.5" />
            <path d="M160 86 l54 22 v46 c0 34 -23 62 -54 76 c-31 -14 -54 -42 -54 -76 v-46z" fill="rgb(16 185 129 / 0.08)" stroke="#10b981" strokeOpacity="0.5" />
            <path d="M136 160 l16 16 l34 -38" fill="none" stroke="#6ee7b7" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
            {CONTROLS.map((_, i) => {
              const a = (i / CONTROLS.length) * Math.PI * 2 - Math.PI / 2;
              return <circle key={i} cx={160 + Math.cos(a) * 140} cy={160 + Math.sin(a) * 140} r="4" fill="#06b6d4" className="animate-pulse-soft" style={{ animationDelay: `${i * 0.3}s` }} />;
            })}
          </svg>
        </div>
        <ul className="reveal reveal-stagger grid gap-4 sm:grid-cols-2 lg:col-span-7">
          {CONTROLS.map((c, i) => (
            <li key={c.title} style={{ "--i": i } as React.CSSProperties} className="flex gap-3 rounded-card border border-border bg-surface-card/80 p-4 transition-colors hover:border-success/50">
              <span className="mt-0.5 inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-success/10 text-emerald-300 ring-1 ring-inset ring-success/30">
                <c.Icon className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-text-main">{c.title}</h3>
                <p className="mt-1 text-xs leading-relaxed text-text-muted">{c.text}</p>
              </div>
            </li>
          ))}
        </ul>
      </div>
    </Section>
  );
}

// ---------------------------------------------------------------- product experience (mockup)
export function Experience({ onSignIn, signedIn }: { onSignIn: () => void; signedIn: boolean }) {
  const tilt = useTilt(3);
  return (
    <section id="experience" aria-labelledby="experience-title" className="scroll-mt-20 py-20 sm:py-24">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="reveal mx-auto max-w-2xl text-center">
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-secondary">Platform experience</p>
          <h2 id="experience-title" className="mt-3 text-3xl font-semibold tracking-tight text-text-main sm:text-4xl">The analyst workspace</h2>
          <p className="mt-4 text-base text-text-muted">Dashboard, findings table and detail panel share one dark, information-dense design system.</p>
        </div>
        <div className="reveal perspective-1200 mt-12">
          <div {...tilt} className={`${tilt.className} relative mx-auto max-w-5xl overflow-hidden rounded-2xl border border-border bg-surface-card shadow-[0_40px_80px_-30px_rgb(0_0_0/0.8)]`}>
            <span className="absolute right-3 top-3 z-10 rounded-full border border-warning/40 bg-warning/10 px-2 py-0.5 text-[11px] text-amber-200">Illustrative product preview — not live data</span>
            <div className="animate-scan pointer-events-none absolute inset-x-0 top-0 h-24 bg-gradient-to-b from-transparent via-primary/10 to-transparent" aria-hidden="true" />
            <DashboardMockup />
          </div>
        </div>
        <div className="reveal mt-8 text-center">
          <Button variant="secondary" onClick={onSignIn}>{signedIn ? "Open the dashboard" : "Sign in to the workspace"}</Button>
        </div>
      </div>
    </section>
  );
}

function DashboardMockup() {
  const rows = [
    ["Missing Anti-clickjacking Header", "Medium", "New", "ZAP"],
    ["TLS certificate expires soon", "Low", "Confirmed", "Nuclei"],
    ["Open service: ssh/22", "Informational", "Accepted Risk", "Nmap"],
    ["Reflected parameter echo", "High", "In Progress", "ZAP"],
  ] as const;
  return (
    <div className="grid grid-cols-[3.5rem_1fr] text-[10px] sm:grid-cols-[11rem_1fr] sm:text-xs" aria-hidden="true">
      <aside className="border-r border-border bg-surface-sidebar p-3">
        <div className="mb-4 flex items-center gap-2 text-text-main"><ShieldCheck className="h-4 w-4 text-primary" /><span className="hidden font-semibold sm:inline">VAPT360</span></div>
        {["Dashboard", "Clients", "Projects", "Assets", "Scan Center", "Vulnerabilities", "Reports"].map((item, i) => (
          <div key={item} className={`mb-1 rounded-md px-2 py-1.5 ${i === 5 ? "bg-primary/15 text-text-main" : "text-text-dim"}`}><span className="hidden sm:inline">{item}</span><span className="sm:hidden">·</span></div>
        ))}
      </aside>
      <div className="p-4">
        <div className="mb-4 grid grid-cols-5 gap-2">
          {[["Critical", "4", "text-red-300"], ["High", "11", "text-orange-300"], ["Medium", "23", "text-amber-300"], ["Low", "17", "text-blue-300"], ["Info", "9", "text-slate-300"]].map(([l, v, c]) => (
            <div key={l} className="rounded-lg border border-border bg-surface-base p-2"><p className="text-text-dim">{l}</p><p className={`text-base font-semibold ${c}`}>{v}</p></div>
          ))}
        </div>
        <div className="overflow-hidden rounded-lg border border-border">
          <div className="grid grid-cols-[1fr_5rem_6rem_4rem] gap-2 border-b border-border bg-surface-raised/40 px-3 py-2 uppercase tracking-wide text-text-dim">
            <span>Finding</span><span>Severity</span><span>Status</span><span>Scanner</span>
          </div>
          {rows.map(([t, s, st, sc]) => (
            <div key={t} className="grid grid-cols-[1fr_5rem_6rem_4rem] items-center gap-2 border-b border-border px-3 py-2 last:border-b-0">
              <span className="truncate text-text-main">{t}</span>
              <span><StatusBadge status={st} /></span>
              <span className="text-text-muted">{s}</span>
              <span className="text-text-muted">{sc}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- CTA
export function FinalCta({ onEnter, signedIn }: { onEnter: () => void; signedIn: boolean }) {
  return (
    <section aria-labelledby="cta-title" className="py-20 sm:py-24">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="reveal relative overflow-hidden rounded-3xl border border-primary/30 bg-gradient-to-br from-surface-card via-surface-raised to-surface-card px-6 py-14 text-center sm:px-12">
          <div className="bg-grid absolute inset-0 opacity-60" aria-hidden="true" />
          <div className="absolute -top-24 left-1/2 h-64 w-[36rem] -translate-x-1/2 rounded-full bg-[radial-gradient(closest-side,rgb(6_182_212/0.25),transparent)] blur-3xl" aria-hidden="true" />
          <h2 id="cta-title" className="relative text-3xl font-semibold tracking-tight text-text-main sm:text-4xl">Bring Your Security Assessment Workflow Together.</h2>
          <p className="relative mx-auto mt-4 max-w-2xl text-base text-text-muted">
            VAPT360 centralizes asset management, security assessment, vulnerability review and reporting so your team
            works from one authoritative, auditable record.
          </p>
          <div className="relative mt-8">
            <Button variant="primary" onClick={onEnter} icon={<ArrowRight className="h-4 w-4" aria-hidden="true" />}>
              {signedIn ? "Enter VAPT360" : "Enter VAPT360 — Sign In"}
            </Button>
          </div>
        </div>
      </div>
    </section>
  );
}
