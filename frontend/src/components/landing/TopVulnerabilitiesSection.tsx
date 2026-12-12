/**
 * "Top vulnerabilities" section of the public landing page.
 *
 * The landing page has no access to customer data, so every row and number
 * here is sample data and is labelled as such. The ordering rules described in
 * the side cards mirror the real endpoint (backend/app/api/routes/dashboard.py
 * `top_vulnerabilities`): active findings grouped by title, CWE and severity,
 * ordered by severity, then number of findings, then title. The bar of a row
 * is drawn from its number of findings (the sort key within one severity), so
 * inside a severity a higher row never has a shorter bar than the one below.
 */
import {
  ArrowDownWideNarrow, Code, Database, Filter, FolderTree, KeyRound, Layers, ListOrdered, Repeat, ShieldAlert, Unlock, UserX,
  type LucideIcon,
} from "lucide-react";
import type { Severity } from "../../types";
import { severityStyles } from "../../utils/severity";
import { SeverityBadge } from "../ui/SeverityBadge";
import { IconTile, PanelHeading, RevealBar, Section, Tag } from "./LandingSections";

interface SampleRow {
  Icon: LucideIcon;
  name: string;
  cwe: string;
  severity: Severity;
  findings: number;
  occurrences: number;
  assets: number;
}

/* Sample rows, already in the order the product would list them: severity first, then findings (descending). */
const SAMPLE_ROWS: SampleRow[] = [
  { Icon: Database, name: "SQL Injection", cwe: "CWE-89", severity: "Critical", findings: 2, occurrences: 5, assets: 2 },
  { Icon: KeyRound, name: "Use of Hard-coded Credentials", cwe: "CWE-798", severity: "Critical", findings: 1, occurrences: 2, assets: 1 },
  { Icon: Code, name: "Cross-site Scripting", cwe: "CWE-79", severity: "High", findings: 6, occurrences: 14, assets: 3 },
  { Icon: UserX, name: "Improper Authentication", cwe: "CWE-287", severity: "High", findings: 3, occurrences: 7, assets: 2 },
  { Icon: FolderTree, name: "Path Traversal", cwe: "CWE-22", severity: "High", findings: 2, occurrences: 4, assets: 2 },
  { Icon: Repeat, name: "Cross-Site Request Forgery", cwe: "CWE-352", severity: "Medium", findings: 5, occurrences: 11, assets: 4 },
  { Icon: Layers, name: "Missing Anti-clickjacking Protection", cwe: "CWE-1021", severity: "Medium", findings: 4, occurrences: 18, assets: 4 },
  { Icon: Unlock, name: "Cleartext Transmission of Sensitive Information", cwe: "CWE-319", severity: "Low", findings: 3, occurrences: 9, assets: 3 },
];

const RULES: { Icon: LucideIcon; title: string; text: string }[] = [
  {
    Icon: ShieldAlert,
    title: "Severity comes first",
    text: "Rows are ordered on the normalized severity scale, from Critical down to Informational. A single critical weakness always sits above a widespread medium one.",
  },
  {
    Icon: ArrowDownWideNarrow,
    title: "Then the number of findings",
    text: "Within one severity, the weakness with more findings ranks higher, and ties fall back to the title in alphabetical order. Occurrences and affected assets are shown beside each row but do not change the order.",
  },
  {
    Icon: Filter,
    title: "Grouped, active and filtered",
    text: "Findings that share a title, CWE and severity become one row. Only New, Confirmed and In Progress findings count, so resolved, accepted and false positive items drop out. The list follows the dashboard filters and shows the first ten rows.",
  },
];

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

export function TopVulnerabilitiesSection() {
  const maxFindings = Math.max(...SAMPLE_ROWS.map((r) => r.findings));
  return (
    <Section id="top-vulnerabilities" band="white" eyebrow="Top vulnerabilities" title="The weaknesses that matter most, at the top"
             intro="The dashboard groups active findings into a ranked list of weaknesses, so a team can see what to fix first and how far each issue spreads across its assets.">
      <div className="reveal mt-12 grid gap-6 lg:grid-cols-5">
        <figure className="min-w-0 rounded-card border border-border bg-surface-base p-5 sm:p-6 lg:col-span-3">
          <figcaption className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <PanelHeading Icon={ListOrdered}>Top vulnerabilities in a project</PanelHeading>
            <Tag tone="warning">Illustrative values</Tag>
          </figcaption>

          <ol className="mt-4 divide-y divide-border" aria-label="Illustrative ranked list of vulnerabilities">
            {SAMPLE_ROWS.map((row, i) => (
              <li key={row.cwe} className="group flex gap-3 py-3.5 first:pt-1 last:pb-0">
                <span className="w-5 shrink-0 pt-2.5 text-right text-xs font-semibold tabular-nums text-text-dim">
                  <span className="sr-only">Rank </span>{i + 1}
                </span>
                <span className="hidden shrink-0 sm:block"><IconTile Icon={row.Icon} size="sm" /></span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-start justify-between gap-3">
                    <p className="min-w-0 text-sm font-semibold leading-snug text-text-main">{row.name}</p>
                    <span className="shrink-0"><SeverityBadge severity={row.severity} /></span>
                  </div>
                  <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-text-muted">
                    <span className="font-mono text-text-dim">{row.cwe}</span>
                    <span>{plural(row.assets, "asset")} affected</span>
                    <span>{plural(row.occurrences, "occurrence")}</span>
                  </p>
                  <div className="mt-2 flex items-center gap-3 text-[11px]">
                    <RevealBar className="h-1.5 flex-1" fraction={row.findings / maxFindings} fill={severityStyles[row.severity].bar} delayMs={i * 90} />
                    <span className="w-16 shrink-0 text-right tabular-nums text-text-muted">{plural(row.findings, "finding")}</span>
                  </div>
                </div>
              </li>
            ))}
          </ol>

          <p className="mt-5 border-t border-border pt-4 text-[11px] leading-relaxed text-text-dim">
            Sample data for illustration, not customer findings. In the application this list comes from the project's own
            findings. Each bar shows the number of findings relative to the largest row, so within one severity a higher row
            never has a shorter bar. A row of a higher severity can still have a shorter bar than a lower severity below it.
          </p>
        </figure>

        <div className="space-y-4 lg:col-span-2">
          <p id="top-vulnerabilities-rules" className="text-xs font-semibold uppercase tracking-[0.2em] text-secondary-fg">How the ranking works</p>
          <ol className="space-y-4" aria-labelledby="top-vulnerabilities-rules">
            {RULES.map((rule, i) => (
              <li key={rule.title} className="group flex gap-4 rounded-card border border-border bg-surface-base p-5">
                <IconTile Icon={rule.Icon} size="sm" />
                <div className="min-w-0">
                  <p className="text-[11px] font-semibold tabular-nums tracking-wider text-text-dim" aria-hidden="true">0{i + 1}</p>
                  <h3 className="mt-0.5 text-sm font-semibold text-text-main">{rule.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-text-muted">{rule.text}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </div>
    </Section>
  );
}
