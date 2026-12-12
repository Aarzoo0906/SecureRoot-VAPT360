/**
 * Content sections of the public landing page. Copy describes what the
 * platform does today; implementation status comes from the same source the
 * dashboard uses (data/demoData.ts `securityModules`, which mirrors the
 * backend registry). Numbers in visualisations are labelled illustrative.
 */
import {
  ArrowRight, Atom, BarChart3, Boxes, Building2, ChevronDown, ChevronUp, ChevronsUp, ClipboardCheck, Database, Eye,
  FileText, Fingerprint, Flame, FolderKanban, Globe, Info, KeyRound, Layers, LayoutDashboard, ListChecks, Lock,
  Network, Plug, Radar, RefreshCw, ScrollText, ShieldAlert, ShieldCheck, Smartphone, Target, UserCheck, Wrench, Zap,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { securityModules } from "../../data/demoData";
import { useTilt } from "../../hooks/useScrollEffects";
import type { SecurityModule } from "../../types";
import { BrandIcon } from "../ui/BrandLogo";
import { Button } from "../ui/Button";
import { StatusBadge } from "../ui/StatusBadge";
import { GovernanceVisual } from "./GovernanceVisual";
import { HeroVisual } from "./HeroVisual";

// ---------------------------------------------------------------- shared bits
/** Background band of a section: the page alternates base / white / navy so sections read as distinct blocks. */
type Band = "base" | "white" | "navy";
const BAND: Record<Band, string> = {
  base: "",
  white: "border-y border-border bg-surface-card",
  navy: "on-navy bg-surface-sidebar",
};

const Eyebrow = ({ children }: { children: ReactNode }) => (
  <p className="inline-flex items-center gap-3 text-xs font-semibold uppercase tracking-[0.2em] text-secondary-fg">
    <span className="h-0.5 w-8 rounded-full bg-secondary" aria-hidden="true" />{children}
  </p>
);

export function Section({ id, eyebrow, title, intro, children, className = "", band = "base" }: {
  id: string; eyebrow: string; title: string; intro?: string; children: ReactNode; className?: string; band?: Band;
}) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className={`scroll-mt-20 py-20 sm:py-24 ${BAND[band]} ${className}`}>
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="reveal max-w-2xl">
          <Eyebrow>{eyebrow}</Eyebrow>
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
         className={`${tilt.className} group relative overflow-hidden rounded-card border border-border bg-surface-card p-6 shadow-card transition-[border-color,box-shadow,transform] duration-300 before:absolute before:inset-x-0 before:top-0 before:h-0.5 before:origin-left before:scale-x-0 before:bg-primary before:transition-transform before:duration-300 hover:-translate-y-1 hover:border-primary/50 hover:shadow-[0_20px_50px_-20px_rgb(18_91_254/0.35)] hover:before:scale-x-100 ${className}`}>
      {children}
    </div>
  );
}

/**
 * Icon in a soft tile tinted with the icon's own tone: the gradient and ring are mixed from
 * `currentColor`, so one component reads on the white, base and navy bands without per-tone classes.
 */
const TILE_TINT: React.CSSProperties = {
  backgroundImage: "linear-gradient(135deg, color-mix(in srgb, currentColor 20%, transparent), color-mix(in srgb, currentColor 6%, transparent))",
};
const TILE_SIZE = {
  sm: { tile: "h-10 w-10 rounded-xl", icon: "h-5 w-5" },
  md: { tile: "h-12 w-12 rounded-2xl", icon: "h-6 w-6" },
} as const;

export const IconTile = ({ Icon, tone = "text-primary", size = "md" }: { Icon: LucideIcon; tone?: string; size?: keyof typeof TILE_SIZE }) => (
  <span style={TILE_TINT}
        className={`inline-flex shrink-0 items-center justify-center bg-surface-card ring-1 ring-inset ring-current/25 transition-transform duration-300 group-hover:-translate-y-0.5 group-hover:scale-105 ${TILE_SIZE[size].tile} ${tone}`}>
    <Icon className={TILE_SIZE[size].icon} strokeWidth={1.75} aria-hidden="true" />
  </span>
);

/** Small icon + label heading used by the panels of the Intelligence section. */
export const PanelHeading = ({ Icon, children }: { Icon: LucideIcon; children: ReactNode }) => (
  <span className="flex items-center gap-2 text-sm font-semibold text-text-main">
    <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary ring-1 ring-inset ring-primary/25">
      <Icon className="h-4 w-4" aria-hidden="true" />
    </span>
    {children}
  </span>
);

/** Small pill used for every tag on the page: neutral for metadata, primary for a category, warning for "illustrative". */
const TAG_TONE = {
  neutral: "border-border-strong bg-surface-raised text-text-muted",
  primary: "border-primary/30 bg-primary/10 text-primary-fg",
  warning: "border-warning/40 bg-warning/10 text-warning-fg",
} as const;

export const Tag = ({ children, tone = "neutral" }: { children: ReactNode; tone?: keyof typeof TAG_TONE }) => (
  <span className={`inline-flex shrink-0 items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${TAG_TONE[tone]}`}>{children}</span>
);

/**
 * Horizontal bar that grows from the left when the enclosing `.reveal` block becomes visible.
 * `fraction` is 0..1 of the track; `fill` is the colour class. Decorative: the value is always printed beside it.
 */
export const RevealBar = ({ fraction, fill, delayMs = 0, className = "" }: { fraction: number; fill: string; delayMs?: number; className?: string }) => (
  <span className={`block overflow-hidden rounded-full bg-surface-raised ${className}`} aria-hidden="true">
    <span className={`block h-full origin-left scale-x-0 rounded-full transition-transform duration-1000 ease-out motion-reduce:transition-none [.is-visible_&]:scale-x-100 ${fill}`}
          style={{ width: `${fraction * 100}%`, transitionDelay: `${delayMs}ms` }} />
  </span>
);

/** One icon per severity, shared by the severity chart and the workspace mockup. */
const SEVERITY_ICON: Record<string, LucideIcon> = {
  Critical: Flame, High: ChevronsUp, Medium: ChevronUp, Low: ChevronDown, Informational: Info, Info,
};

// ---------------------------------------------------------------- hero
const HERO_STATS: { v: string; l: string; Icon: LucideIcon }[] = [
  { v: "5", l: "scanners integrated", Icon: Radar },
  { v: "4", l: "assessment categories", Icon: Layers },
  { v: "1", l: "source of truth", Icon: Database },
];

export function Hero({ onExplore, onSignIn, signedIn }: { onExplore: () => void; onSignIn: () => void; signedIn: boolean }) {
  return (
    <section id="home" aria-labelledby="hero-title" className="on-navy relative isolate overflow-hidden bg-surface-sidebar pt-28 pb-16 sm:pt-36 sm:pb-24">
      <div className="mx-auto grid max-w-7xl items-center gap-12 px-4 sm:px-6 lg:grid-cols-12 lg:px-8">
        <div className="lg:col-span-6">
          <p className="animate-rise inline-flex items-center gap-2 rounded-full border border-border-strong bg-surface-card px-3 py-1 text-xs text-text-muted">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-secondary" aria-hidden="true" />
            Internal VAPT management platform · SecureRoot Risk Advisory LLP
          </p>
          <h1 id="hero-title" className="animate-rise mt-6 text-4xl font-semibold leading-[1.05] tracking-tight text-text-main sm:text-5xl lg:text-6xl" style={{ animationDelay: "80ms" }}>
            See Every Vulnerability.<br />
            <span className="text-secondary">Secure Every Asset.</span>
          </h1>
          <p className="animate-rise mt-6 max-w-xl text-base leading-relaxed text-text-muted sm:text-lg" style={{ animationDelay: "160ms" }}>
            An integrated vulnerability assessment and security management platform designed to help security
            teams manage assets, assess exposure, track findings and generate actionable security insights.
          </p>
          <div className="animate-rise mt-8 flex flex-wrap gap-3" style={{ animationDelay: "240ms" }}>
            <Button variant="primary" onClick={onExplore} icon={<ArrowRight className="h-4 w-4" aria-hidden="true" />}>Explore the Platform</Button>
            {/* The secondary variant's hover text colour is not re-pointed under .on-navy; keep it light here. */}
            <Button variant="secondary" className="hover:text-text-main!" onClick={onSignIn}>{signedIn ? "Enter AutoInspect" : "Sign In"}</Button>
          </div>
          <dl className="animate-rise mt-10 grid max-w-lg grid-cols-3 gap-4 border-t border-border pt-6 text-sm" style={{ animationDelay: "320ms" }}>
            {HERO_STATS.map(({ v, l, Icon }) => (
              <div key={l}>
                <dt className="flex items-start gap-1.5 text-xs text-text-dim">
                  <Icon className="mt-px h-3.5 w-3.5 shrink-0 text-secondary" aria-hidden="true" />{l}
                </dt>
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

const CAPABILITY_ICON: Record<string, LucideIcon> = {
  "Nmap": Network, "OWASP ZAP": Zap, "Nuclei": Atom, "Vulnerability Management": ShieldAlert, "Asset Inventory": Boxes,
  "Security Assessment": Radar, "Evidence Management": Eye, "Risk Tracking": Target, "Scope Validation": ClipboardCheck,
  "Audit Logging": ScrollText, "Finding Deduplication": Fingerprint, "Role-based Access": UserCheck,
};

export function Marquee() {
  const items = [...CAPABILITIES, ...CAPABILITIES];
  return (
    <div className="border-y border-border bg-surface-card py-4">
      <div className="mask-fade-x overflow-hidden">
        <ul className="animate-marquee flex w-max gap-10 whitespace-nowrap text-sm text-text-muted" aria-label="Supported technologies and capabilities">
          {items.map((item, i) => {
            const Icon = CAPABILITY_ICON[item] ?? ShieldCheck;
            return (
              <li key={`${item}-${i}`} aria-hidden={i >= CAPABILITIES.length} className="flex items-center gap-2.5">
                <Icon className="h-4 w-4 shrink-0 text-secondary" aria-hidden="true" />{item}
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- platform overview
const OVERVIEW: { Icon: LucideIcon; title: string; text: string; tone: string }[] = [
  { Icon: Boxes, title: "Asset Management", text: "Clients, projects and typed assets (domains, hosts, ranges, URLs, APIs, apps) in one inventory.", tone: "text-primary" },
  { Icon: Radar, title: "Security Assessment", text: "Authorized, scope-checked scans run by a worker through a controlled egress path.", tone: "text-secondary-fg" },
  { Icon: ShieldAlert, title: "Vulnerability Management", text: "One finding per unique issue per asset, with occurrence history and an analyst-controlled lifecycle.", tone: "text-critical-fg" },
  { Icon: Target, title: "Risk Prioritization", text: "Normalized severity with scanner provenance, CVSS where available, and correlation across tools.", tone: "text-warning-fg" },
  { Icon: Eye, title: "Evidence Management", text: "Redacted, bounded excerpts hashed as stored. Raw requests, responses and secrets never persist.", tone: "text-accent-violet-fg" },
  { Icon: FileText, title: "Security Reporting", text: "Dashboards, PDF assessment reports and report history, scoped to each client project.", tone: "text-success-fg" },
];

export function PlatformOverview() {
  return (
    <Section id="platform" eyebrow="Platform" title="One place for the whole assessment lifecycle"
             intro="AutoInspect replaces spreadsheets and scattered scanner output with a single, auditable record of what was tested, what was found and what was decided.">
      {/* One panel divided by hairlines: the gap colour shows through as the dividers. */}
      <ul className="reveal reveal-stagger mt-12 grid gap-px overflow-hidden rounded-card border border-border bg-border shadow-card sm:grid-cols-2 lg:grid-cols-3">
        {OVERVIEW.map((item, i) => (
          <li key={item.title} style={{ "--i": i } as React.CSSProperties} className="group bg-surface-card p-7 transition-colors hover:bg-surface-base">
            <div className="flex items-center justify-between">
              <IconTile Icon={item.Icon} tone={item.tone} />
              <span className="text-xs font-semibold tabular-nums tracking-wider text-text-dim">0{i + 1}</span>
            </div>
            <h3 className="mt-5 text-base font-semibold text-text-main">{item.title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-text-muted">{item.text}</p>
          </li>
        ))}
      </ul>
    </Section>
  );
}

// ---------------------------------------------------------------- security modules
const MODULE_ICON: Record<SecurityModule["key"], LucideIcon> = {
  web: Globe, api: Plug, mobile: Smartphone, network: Network,
};
const MODULE_DETAIL: Record<SecurityModule["key"], string> = {
  web: "Passive baseline scanning of in-scope web applications.",
  api: "OpenAPI specification import with an endpoint inventory, offline checks of the imported specification, and baseline Nuclei templates run against the API's base URL. Imported endpoints are not sent to Nuclei.",
  mobile: "Static analysis of uploaded Android APK builds. iOS IPA files are not supported in this release.",
  network: "Host discovery and service enumeration for approved hosts and address ranges.",
};

export function Modules() {
  return (
    <Section id="modules" eyebrow="Security modules" title="Four assessment categories, one workflow"
             intro="Web application, API, mobile application and network security. Status reflects the backend as it stands: integrated adapters are tested end to end with fake processes; nothing is labelled operational that cannot run today.">
      <div className="reveal reveal-stagger mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
        {securityModules.map((m, i) => {
          const Icon = MODULE_ICON[m.key];
          return (
            <TiltCard key={m.key} style={{ "--i": i } as React.CSSProperties} className="flex flex-col">
              <div className="flex items-start justify-between gap-3">
                <IconTile Icon={Icon} tone={m.status === "Integrated" ? "text-success-fg" : m.status === "In Development" ? "text-primary" : "text-text-muted"} />
                <StatusBadge status={m.status} />
              </div>
              <h3 className="mt-5 text-base font-semibold text-text-main">{m.name}</h3>
              <p className="mb-5 mt-2 text-sm leading-relaxed text-text-muted">{MODULE_DETAIL[m.key]}</p>
              <p className="-mx-6 -mb-6 mt-auto flex items-start gap-2 border-t border-border bg-surface-base px-6 py-3 text-xs text-text-dim">
                <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
                <span>Tooling: <span className="text-text-muted">{m.tools}</span></span>
              </p>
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
  { Icon: FileText, title: "Security Report", text: "PDF assessment reports with history." },
];

export function Workflow() {
  return (
    <Section id="workflow" band="navy" eyebrow="Workflow" title="From client to report, every step recorded"
             intro="Each stage is a real object in the platform with its own audit trail, so a finding can always be traced back to the authorization that allowed the scan.">
      <div className="reveal relative mt-12">
        {/* Connecting line with a travelling pulse (desktop) */}
        <svg className="pointer-events-none absolute inset-x-6 top-7 hidden h-px lg:block" aria-hidden="true" preserveAspectRatio="none" viewBox="0 0 100 1">
          <line x1="0" y1="0.5" x2="100" y2="0.5" stroke="var(--color-border-strong)" strokeWidth="1" vectorEffect="non-scaling-stroke" />
          <line x1="0" y1="0.5" x2="100" y2="0.5" stroke="var(--color-secondary)" strokeWidth="1" strokeDasharray="2 10" className="animate-dash" vectorEffect="non-scaling-stroke" />
        </svg>
        <ol className="reveal-stagger relative grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {STAGES.map((s, i) => (
            <li key={s.title} style={{ "--i": i } as React.CSSProperties} className="relative rounded-card border border-border bg-surface-card p-5 transition-colors hover:border-secondary/60">
              <div className="flex items-center gap-3">
                <span className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-secondary/60 bg-surface-base text-secondary ring-4 ring-secondary/10">
                  <s.Icon className="h-4 w-4" aria-hidden="true" />
                  {i === 4 && <span className="animate-ring absolute inset-0 rounded-full border border-secondary" aria-hidden="true" />}
                </span>
                <span className="text-[11px] font-semibold tracking-wider text-text-dim">0{i + 1}</span>
              </div>
              <h3 className="mt-4 text-sm font-semibold text-text-main">{s.title}</h3>
              <p className="mt-1 text-xs leading-relaxed text-text-muted">{s.text}</p>
            </li>
          ))}
        </ol>
      </div>
    </Section>
  );
}

// ---------------------------------------------------------------- vulnerability intelligence (illustrative)
const SEVERITIES = [
  { label: "Critical", value: 4, color: "bg-critical", text: "text-critical-fg" },
  { label: "High", value: 11, color: "bg-high", text: "text-high-fg" },
  { label: "Medium", value: 23, color: "bg-medium", text: "text-medium-fg" },
  { label: "Low", value: 17, color: "bg-low", text: "text-low-fg" },
  { label: "Informational", value: 9, color: "bg-info", text: "text-info-fg" },
];
const LIFECYCLE = ["New", "Confirmed", "In Progress", "Resolved", "Accepted Risk", "False Positive"] as const;

export function Intelligence() {
  const max = Math.max(...SEVERITIES.map((s) => s.value));
  return (
    <Section id="capabilities" band="white" eyebrow="Vulnerability intelligence" title="Findings you can reason about"
             intro="Every scanner result is normalized to one severity scale with its original label kept, fingerprinted so repeat detections update the same finding, and moved through an explicit lifecycle by analysts.">
      <div className="reveal mt-12 grid gap-6 lg:grid-cols-5">
        <figure className="rounded-card border border-border bg-surface-base p-6 lg:col-span-3">
          <figcaption className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <PanelHeading Icon={BarChart3}>Active findings by severity</PanelHeading>
            <Tag tone="warning">Illustrative values</Tag>
          </figcaption>
          <ul className="mt-5 space-y-3" aria-label="Illustrative severity distribution">
            {SEVERITIES.map((s, i) => {
              const SeverityIcon = SEVERITY_ICON[s.label] ?? Info;
              return (
              <li key={s.label} className="grid grid-cols-[7.5rem_1fr_2rem] items-center gap-3 text-xs">
                <span className={`flex items-center gap-1.5 ${s.text}`}><SeverityIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />{s.label}</span>
                <RevealBar className="h-2.5" fraction={s.value / max} fill={s.color} delayMs={i * 120} />
                <span className="text-right tabular-nums text-text-muted">{s.value}</span>
              </li>
              );
            })}
          </ul>
          <p className="mt-4 text-[11px] text-text-dim">Numbers are a design illustration, not customer data. In the application these come from <code className="font-mono">/api/v1/findings/summary</code>.</p>
        </figure>
        <div className="space-y-4 lg:col-span-2">
          <div className="rounded-card border border-border bg-surface-base p-6">
            <h3><PanelHeading Icon={RefreshCw}>Lifecycle</PanelHeading></h3>
            <ul className="mt-3 flex flex-wrap gap-2">
              {LIFECYCLE.map((s) => <li key={s}><StatusBadge status={s} /></li>)}
            </ul>
            <p className="mt-3 text-xs leading-relaxed text-text-muted">Closing verdicts need a written reason; a resolved finding that reappears is reopened automatically; accepted risk can carry an expiry.</p>
          </div>
          <div className="rounded-card border border-border bg-surface-base p-6">
            <h3><PanelHeading Icon={Fingerprint}>Identity</PanelHeading></h3>
            <p className="mt-3 text-xs leading-relaxed text-text-muted">A finding is keyed by asset, scanner, rule, normalized location and parameter — so <span className="font-mono text-text-main">?q=1</span> and <span className="font-mono text-text-main">?q=2</span> are one issue, and two parameters are two.</p>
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
    <Section id="about" band="white" eyebrow="Security & governance" title="Built to test carefully"
             intro="These are the controls implemented in the platform today. AutoInspect makes no compliance certification claims.">
      <div className="mt-12 grid items-start gap-10 lg:grid-cols-12">
        <div className="reveal mx-auto w-full max-w-sm lg:col-span-5">
          <GovernanceVisual />
        </div>
        <ul className="reveal reveal-stagger grid gap-4 sm:grid-cols-2 lg:col-span-7">
          {CONTROLS.map((c, i) => (
            <li key={c.title} style={{ "--i": i } as React.CSSProperties} className="group flex gap-3 rounded-card border border-border bg-surface-base p-4 transition-[border-color,box-shadow] hover:border-success/50 hover:shadow-card">
              <IconTile Icon={c.Icon} tone="text-success-fg" size="sm" />
              <div className="min-w-0">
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
          <Eyebrow>Platform experience</Eyebrow>
          <h2 id="experience-title" className="mt-3 text-3xl font-semibold tracking-tight text-text-main sm:text-4xl">The analyst workspace</h2>
          <p className="mt-4 text-base text-text-muted">Dashboard, findings table and detail panel share one information-dense design system.</p>
          <p className="mt-4"><Tag tone="warning">Illustrative product preview — not live data</Tag></p>
        </div>
        <div className="reveal perspective-1200 mt-12">
          <div {...tilt} className={`${tilt.className} relative mx-auto max-w-5xl overflow-hidden rounded-2xl border border-border-strong bg-surface-card shadow-[0_30px_70px_-30px_rgb(3_10_53/0.35)]`}>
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

const MOCK_NAV: { label: string; Icon: LucideIcon }[] = [
  { label: "Dashboard", Icon: LayoutDashboard },
  { label: "Clients", Icon: Building2 },
  { label: "Projects", Icon: FolderKanban },
  { label: "Assets", Icon: Boxes },
  { label: "Scan Center", Icon: Radar },
  { label: "Vulnerabilities", Icon: ShieldAlert },
  { label: "Reports", Icon: FileText },
];

const MOCK_ROWS = [
  ["Missing Anti-clickjacking Header", "Medium", "New", "ZAP"],
  ["TLS certificate expires soon", "Low", "Confirmed", "Nuclei"],
  ["Open service: ssh/22", "Informational", "Accepted Risk", "Nmap"],
  ["Reflected parameter echo", "High", "In Progress", "ZAP"],
] as const;
const MOCK_TILES = [
  ["Critical", "4", "text-critical-fg"], ["High", "11", "text-high-fg"], ["Medium", "23", "text-medium-fg"],
  ["Low", "17", "text-low-fg"], ["Info", "9", "text-info-fg"],
] as const;
/** Table row of the mockup: the scanner column is dropped below `sm` so the finding title keeps some width. */
const MOCK_ROW = "grid grid-cols-[1fr_4.5rem_6rem] items-center gap-2 px-3 py-2 sm:grid-cols-[1fr_5rem_6rem_4rem]";

function DashboardMockup() {
  return (
    <div className="grid grid-cols-[3.5rem_1fr] text-[10px] sm:grid-cols-[11rem_1fr] sm:text-xs" aria-hidden="true">
      <aside className="on-navy border-r border-border bg-surface-sidebar p-3">
        <div className="mb-4 flex items-center justify-center gap-2 text-text-main sm:justify-start"><BrandIcon className="h-6 w-6" /><span className="hidden font-semibold sm:inline">AutoInspect</span></div>
        {MOCK_NAV.map(({ label, Icon }, i) => (
          <div key={label} className={`mb-1 flex items-center justify-center gap-2 rounded-md px-2 py-1.5 sm:justify-start ${i === 5 ? "bg-primary/15 text-text-main" : "text-text-dim"}`}>
            <Icon className={`h-3.5 w-3.5 shrink-0 ${i === 5 ? "text-secondary" : ""}`} />
            <span className="hidden truncate sm:inline">{label}</span>
          </div>
        ))}
      </aside>
      <div className="p-4">
        <div className="mb-4 grid grid-cols-5 gap-2">
          {MOCK_TILES.map(([l, v, c]) => {
            const SeverityIcon = SEVERITY_ICON[l] ?? Info;
            return (
              <div key={l} className="min-w-0 rounded-lg border border-border bg-surface-base p-2">
                <p className="flex flex-col gap-1 text-text-dim sm:flex-row sm:items-center sm:gap-1.5">
                  <SeverityIcon className={`h-3.5 w-3.5 shrink-0 ${c}`} /><span className="truncate">{l}</span>
                </p>
                <p className={`text-base font-semibold ${c}`}>{v}</p>
              </div>
            );
          })}
        </div>
        <div className="overflow-hidden rounded-lg border border-border">
          <div className={`${MOCK_ROW} border-b border-border bg-surface-raised uppercase tracking-wide text-text-dim`}>
            <span>Finding</span><span>Severity</span><span>Status</span><span className="hidden sm:inline">Scanner</span>
          </div>
          {MOCK_ROWS.map(([t, s, st, sc]) => (
            <div key={t} className={`${MOCK_ROW} border-b border-border last:border-b-0`}>
              <span className="truncate text-text-main">{t}</span>
              <span className="text-text-muted">{s}</span>
              <span><StatusBadge status={st} /></span>
              <span className="hidden text-text-muted sm:inline">{sc}</span>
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
        <div className="on-navy reveal relative overflow-hidden rounded-3xl bg-surface-sidebar px-6 py-16 text-center sm:px-12">
          <span className="absolute inset-x-0 top-0 h-1 bg-gradient-to-r from-primary via-secondary to-primary" aria-hidden="true" />
          <span className="relative mx-auto mb-6 flex h-14 w-14 items-center justify-center rounded-2xl border border-secondary/40 bg-surface-card text-secondary ring-4 ring-secondary/10" aria-hidden="true">
            <ShieldCheck className="h-7 w-7" strokeWidth={1.75} />
          </span>
          <h2 id="cta-title" className="relative text-3xl font-semibold tracking-tight text-text-main sm:text-4xl">Bring Your Security Assessment Workflow Together.</h2>
          <p className="relative mx-auto mt-4 max-w-2xl text-base text-text-muted">
            AutoInspect centralizes asset management, security assessment, vulnerability review and reporting so your team
            works from one authoritative, auditable record.
          </p>
          <div className="relative mt-8">
            <Button variant="primary" onClick={onEnter} icon={<ArrowRight className="h-4 w-4" aria-hidden="true" />}>
              {signedIn ? "Enter AutoInspect" : "Enter AutoInspect — Sign In"}
            </Button>
          </div>
        </div>
      </div>
    </section>
  );
}
