/**
 * "Capabilities" section of the public landing page: the specific features behind the broad "Platform" items.
 * Every card describes something that exists in the code today. Modules that are off by default
 * (backend feature flags, app/modules/<name>/module.py) carry an "Optional module" tag.
 */
import {
  BellRing, Bot, Building2, FileCheck2, FileUp, GitCompare, LayoutDashboard, Package, Route, Search, Ship,
  SlidersHorizontal, type LucideIcon,
} from "lucide-react";
import { IconTile, Section, Tag } from "./LandingSections";

interface Capability {
  Icon: LucideIcon;
  title: string;
  text: string;
  /** Icon colour (token class). */
  tone: string;
  /** Off by default: enabled by the platform operator. */
  optional?: boolean;
  /** Headline card: spans two columns on large screens and lists a few specifics. */
  featured?: boolean;
  points?: string[];
}

// Order matters: on the four-column grid each row holds one headline card (two columns) and two standard cards.
const CAPABILITIES: Capability[] = [
  {
    Icon: Route, title: "Attack-path maps", tone: "text-primary", featured: true,
    text: "Each finding, and the most severe findings of a project, are drawn as a map from attacker position to weakness, asset and objective. The map uses recorded finding and asset fields only, and missing data is shown as missing.",
    points: ["Confirmed by an analyst", "Detected by a scanner", "Theoretical", "Blocked when resolved"],
  },
  {
    Icon: Bot, title: "AI assistant", tone: "text-accent-violet-fg", optional: true,
    text: "Explains a finding, suggests remediation, summarises findings and writes an analysis of the attack-path map. Advisory only: answers are labelled AI-generated and change nothing. Needs a model key.",
  },
  {
    Icon: BellRing, title: "Notifications", tone: "text-warning-fg", optional: true,
    text: "Send new or reopened findings, failed scans, generated reports and authorisation changes to email, Slack, Microsoft Teams, Zoho Cliq or Jira.",
  },
  {
    Icon: GitCompare, title: "Scan comparison", tone: "text-secondary-fg",
    text: "Compare a completed scan job with an earlier one for the same asset, module and scanner. Findings no longer observed are listed as candidates, never marked resolved automatically.",
  },
  {
    Icon: SlidersHorizontal, title: "Scan profiles and jobs", tone: "text-primary-fg",
    text: "Queue a job from a fixed catalogue of scan profiles, follow it in the scan history, and rerun or cancel it.",
  },
  {
    Icon: Package, title: "SBOM import and component inventory", tone: "text-success-fg", optional: true, featured: true,
    text: "Upload a software bill of materials, browse the components it lists, and match them against an offline vulnerability catalogue for the project.",
    points: ["CycloneDX 1.4 to 1.6", "SPDX 2.2 and 2.3", "Offline OSV / NVD catalogue"],
  },
  {
    Icon: Ship, title: "Container image and registry scanning", tone: "text-primary", optional: true, featured: true,
    text: "Register the registries your organisation uses and scan images as ordinary authorised scan jobs. The generated SBOM is imported for vulnerability analysis. Requires the SBOM modules.",
    points: ["Registry allowlist", "Scan history", "Tag drift", "Per-image PDF report"],
  },
  {
    Icon: FileCheck2, title: "VEX and analyst decisions", tone: "text-accent-violet-fg", optional: true,
    text: "Upload CycloneDX VEX or OpenVEX documents. Statements apply only to components with an exact package URL or CPE match, and analysts review each one.",
  },
  {
    Icon: FileUp, title: "Greenbone report import", tone: "text-secondary-fg",
    text: "Import a Greenbone / OpenVAS XML report for an approved network asset. It is recorded as a completed scan job and its findings are ingested.",
  },
  {
    Icon: Search, title: "Global search", tone: "text-primary-fg",
    text: "Search clients, projects, assets and findings from the top bar. Results are limited to what your role and projects allow.",
  },
  {
    Icon: LayoutDashboard, title: "Two dashboard views", tone: "text-success-fg",
    text: "A simplified view with the headline numbers and trends, and a detailed view with every widget. Your choice is remembered in the browser.",
  },
  {
    Icon: Building2, title: "Organisations, project access and audit activity", tone: "text-primary", featured: true,
    text: "Each organisation is a separate tenant with invited users and per-project membership. The platform operator manages organisations without access to their assessment data, and Organisation Admins can browse audit activity by event type.",
    points: ["Super Admin", "Organisation Admin", "Analyst", "Viewer"],
  },
];

export function CapabilitiesSection() {
  return (
    <Section id="features" band="base" eyebrow="Capabilities" title="What the platform can do today"
             intro="The specific features behind the workflow. Everything listed here is implemented. Optional modules are off by default and are switched on by the platform operator.">
      <ul className="reveal reveal-stagger mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
        {CAPABILITIES.map((c, i) => (
          <li key={c.title} style={{ "--i": i } as React.CSSProperties}
              className={`group flex flex-col rounded-card border bg-surface-card p-6 shadow-card transition-[border-color,transform] duration-300 hover:-translate-y-0.5 hover:border-border-strong ${c.featured ? "border-border-strong sm:col-span-2" : "border-border"}`}>
            <div className="flex items-start justify-between gap-3">
              <IconTile Icon={c.Icon} tone={c.tone} />
              {c.optional && <Tag>Optional module</Tag>}
            </div>
            <h3 className="mt-5 text-base font-semibold text-text-main">{c.title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-text-muted">{c.text}</p>
            {c.points && (
              <ul className="mt-auto flex flex-wrap gap-2 pt-5" aria-label={`${c.title}: details`}>
                {c.points.map((point) => (
                  <li key={point} className="flex"><Tag>{point}</Tag></li>
                ))}
              </ul>
            )}
          </li>
        ))}
      </ul>
      <p className="reveal mt-6 text-xs text-text-dim">
        Optional modules are separate backend feature flags. When one is off, its API routes are not loaded.
      </p>
    </Section>
  );
}
