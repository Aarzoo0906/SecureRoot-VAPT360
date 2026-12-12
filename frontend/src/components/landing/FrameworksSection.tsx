/**
 * "Frameworks and standards" section of the public landing page.
 *
 * House rule: list only what the code really reads or produces, and say how.
 * Every entry below is backed by the backend (see the `evidence` note on each
 * item); nothing here is a certification or compliance claim.
 */
import {
  Bug, FileCheck, FileText, Fingerprint, Gauge, Hash, Package, ShieldAlert, TrendingUp, type LucideIcon,
} from "lucide-react";
import { IconTile, Section, Tag } from "./LandingSections";

type Framework = {
  Icon: LucideIcon;
  /** Short name shown as the card title. */
  name: string;
  fullName: string;
  /** One sentence on how the platform uses it. */
  use: string;
  /** Kind of standard, shown as a small tag. */
  kind: string;
  tone: string;
  /** Where in the backend this is implemented (not rendered). */
  evidence: string;
};

const FRAMEWORKS: Framework[] = [
  {
    Icon: Gauge, name: "CVSS", fullName: "Common Vulnerability Scoring System", kind: "Scoring", tone: "text-warning-fg",
    use: "Findings keep the CVSS score, vector and version (2.0, 3.0, 3.1 or 4.0) when the scanner or catalogue supplies them.",
    evidence: "backend/app/models/finding.py, backend/app/modules/sbom/vulnerabilities/cvss.py",
  },
  {
    Icon: Bug, name: "CWE", fullName: "Common Weakness Enumeration", kind: "Classification", tone: "text-critical-fg",
    use: "A finding records its CWE identifier where the scanner reports one, and the findings list can be filtered by it.",
    evidence: "backend/app/models/finding.py, backend/app/api/routes/findings.py",
  },
  {
    Icon: Hash, name: "CVE", fullName: "Common Vulnerabilities and Exposures", kind: "Identifier", tone: "text-primary",
    use: "Findings carry CVE identifiers, and SBOM components are matched against an offline catalogue imported from OSV and NVD files.",
    evidence: "backend/app/models/finding.py, backend/app/modules/sbom/catalogue/osv.py, backend/app/modules/sbom/catalogue/nvd.py",
  },
  {
    Icon: Package, name: "CycloneDX", fullName: "OWASP CycloneDX bill of materials", kind: "SBOM format", tone: "text-secondary-fg",
    use: "The SBOM module reads uploaded CycloneDX 1.4 to 1.6 documents in JSON or XML and normalises their components and dependencies.",
    evidence: "backend/app/modules/sbom/parsers/cyclonedx/, backend/app/modules/sbom/parsers/detector.py",
  },
  {
    Icon: FileText, name: "SPDX", fullName: "Software Package Data Exchange", kind: "SBOM format", tone: "text-secondary-fg",
    use: "The SBOM module reads uploaded SPDX 2.2 and 2.3 documents in JSON or tag-value form; SPDX 3 and RDF files are refused with a clear message.",
    evidence: "backend/app/modules/sbom/parsers/spdx/, backend/app/modules/sbom/parsers/detector.py",
  },
  {
    Icon: FileCheck, name: "VEX", fullName: "Vulnerability Exploitability eXchange (OpenVEX and CycloneDX VEX)", kind: "Advisory format", tone: "text-success-fg",
    use: "Uploaded OpenVEX and CycloneDX VEX statements are correlated with SBOM components for an analyst to accept or reject; signatures are not verified.",
    evidence: "backend/app/models/sbom_vex.py, backend/app/modules/sbom_vex/",
  },
  {
    Icon: ShieldAlert, name: "CISA KEV", fullName: "Known Exploited Vulnerabilities catalogue", kind: "Exploitation data", tone: "text-critical-fg",
    use: "An operator imports the KEV file offline, and catalogue vulnerabilities listed in it are marked as known exploited.",
    evidence: "backend/app/modules/sbom/catalogue/exploit.py, backend/app/models/vulnerability.py",
  },
  {
    Icon: TrendingUp, name: "EPSS", fullName: "Exploit Prediction Scoring System (FIRST)", kind: "Exploitation data", tone: "text-warning-fg",
    use: "An operator imports the daily EPSS file offline, and each score is shown with the date it was published.",
    evidence: "backend/app/modules/sbom/catalogue/exploit.py, backend/app/models/vulnerability.py",
  },
  {
    Icon: Fingerprint, name: "PURL and CPE", fullName: "Package URL and Common Platform Enumeration 2.3", kind: "Component identity", tone: "text-primary",
    use: "SBOM components are matched to vulnerabilities and VEX statements by exact PURL or CPE identity, never by name similarity.",
    evidence: "backend/app/modules/sbom/vulnerabilities/purl.py, backend/app/modules/sbom/vulnerabilities/cpe.py",
  },
];

export function FrameworksSection() {
  return (
    <Section id="frameworks" band="white" eyebrow="Frameworks & standards" title="The standards AutoInspect reads and records"
             intro="Open scoring systems, identifiers and file formats that the platform works with today. Each one is listed with how it is actually used.">
      <ul className="reveal reveal-stagger mt-12 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3">
        {FRAMEWORKS.map((f, i) => (
          <li key={f.name} style={{ "--i": i } as React.CSSProperties}
              className="group flex flex-col rounded-card border border-border bg-surface-base p-6 transition-colors hover:border-border-strong">
            <div className="flex items-start justify-between gap-3">
              <IconTile Icon={f.Icon} tone={f.tone} />
              <Tag tone="primary">{f.kind}</Tag>
            </div>
            <h3 className="mt-5 text-base font-semibold text-text-main">{f.name}</h3>
            <p className="mt-1 text-xs text-text-dim">{f.fullName}</p>
            <p className="mt-3 text-sm leading-relaxed text-text-muted">{f.use}</p>
          </li>
        ))}
      </ul>
      <p className="reveal mt-8 text-xs leading-relaxed text-text-dim">
        These are standards the platform reads or records, not certifications. AutoInspect makes no compliance certification claims.
      </p>
    </Section>
  );
}
