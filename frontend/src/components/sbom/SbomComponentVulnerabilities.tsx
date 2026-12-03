/**
 * Vulnerabilities tab of the component detail (Phase 2A, checkpoint 2A.4).
 *
 * Data: GET /api/v1/sbom/components/{identity_key}/vulnerabilities?project_id=
 * — the component's result in the project's latest COMPLETED analysis and its
 * stored matches. Nothing is evaluated here; the tab shows what the analysis
 * recorded, with the freshness of that analysis. A probable match is never
 * shown as confirmed, and no match is described as exploitable.
 */
import { ExternalLink } from "lucide-react";
import type { ReactNode } from "react";
import { useResource } from "../../hooks/useResource";
import { getComponentVulnerabilities, type ComponentVulnerabilities, type VulnerabilityMatch } from "../../services/sbomVulnerabilities";
import { isRoutableVulnerabilityId, MATCH_CLASS_ORDER, reasonLabel } from "../../utils/sbomVulnerabilities";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { EmptyState, ResourceState } from "../ui/States";
import { AnalysisLine, Evidence, FreshnessNotice, MatchClassBadge, ReasonChips } from "./SbomVulnerabilityCommon";
import { PairRiskCard } from "./SbomRiskCommon";

interface Props {
  projectId: string;
  identityKey: string;
  /** Open the project-level vulnerability detail (`#/sbom-vulnerabilities/<id>`). */
  onOpenVulnerability?: (vulnId: string) => void;
}

export function SbomComponentVulnerabilities({ projectId, identityKey, onOpenVulnerability }: Props) {
  const resource = useResource(`sbom-component-vulns:${projectId}:${identityKey}`,
                               (signal) => getComponentVulnerabilities(identityKey, projectId, signal));
  return (
    <ResourceState state={resource.state} onRetry={resource.reload}>
      {(data) => <Panel data={data} onOpenVulnerability={onOpenVulnerability} />}
    </ResourceState>
  );
}

function Panel({ data, onOpenVulnerability }: { data: ComponentVulnerabilities; onOpenVulnerability?: (id: string) => void }) {
  if (!data.analysis) {
    return (
      <Card>
        <EmptyState title="Not analysed yet">
          No vulnerability analysis of this project has completed. An analyst or admin can run one from SBOM Vulnerabilities.
        </EmptyState>
      </Card>
    );
  }
  const r = data.result;
  const matches = [...data.matches].sort((a, b) => MATCH_CLASS_ORDER[a.match_class] - MATCH_CLASS_ORDER[b.match_class]
                                                  || a.canonical_id.localeCompare(b.canonical_id));
  return (
    <div className="space-y-4">
      <FreshnessNotice freshness={data.freshness} />
      <Card className="p-5">
        <h3 className="text-sm font-semibold text-text-main">Latest completed analysis</h3>
        <AnalysisLine analysis={data.analysis} />
        {!r ? (
          <p className="mt-3 text-xs text-text-muted">This component version was not part of that analysis (it was imported afterwards). Run a new analysis to include it.</p>
        ) : (
          <dl className="mt-3 grid gap-4 text-sm md:grid-cols-2 xl:grid-cols-3">
            <Item label="Identification">
              {r.identification_status === "identified" ? `Identified (${r.identifier_kind.replace("_", " + ").toUpperCase()})` : "Not identified"}
              {r.reason_code && <span className="block text-xs text-text-muted">{reasonLabel(r.reason_code)}</span>}
            </Item>
            <Item label="Ecosystem">{r.ecosystem ?? "—"}</Item>
            <Item label="Package">{r.package_name_original ?? r.package_name ?? "—"}</Item>
            <Item label="Evaluated version">{r.evaluated_version ?? "—"}{r.version_source && <span className="block text-xs text-text-muted">from {r.version_source}</span>}</Item>
            <Item label="Package URL" mono>{r.purl ?? "—"}</Item>
            <Item label="CPE" mono>{r.cpe ?? "—"}</Item>
            <Item label="Matches">
              {r.confirmed_count} confirmed · {r.probable_count} probable · {r.insufficient_count} insufficient information
              <span className="block text-xs text-text-muted">{r.no_match_count} source records checked without a match</span>
            </Item>
          </dl>
        )}
      </Card>
      <Card className="overflow-hidden">
        <div className="px-5 pt-4">
          <h3 className="text-sm font-semibold text-text-main">Vulnerability matches</h3>
          <p className="text-xs text-text-muted">
            Matches come from imported OSV and NVD data. Only OSV can confirm a match; probable matches need review. A match does not mean the component is exploitable.
          </p>
        </div>
        {matches.length === 0 ? (
          <EmptyState compact title="No matches">No imported vulnerability record matched this component version.</EmptyState>
        ) : (
          <ul className="divide-y divide-border" aria-label="Vulnerability matches">
            {matches.map((m) => <MatchRow key={m.source_record_id} m={m} onOpenVulnerability={onOpenVulnerability} />)}
          </ul>
        )}
      </Card>
      <PairRiskCard risks={data.risk ?? []} title="Contextual risk by vulnerability" showVulnerability />
    </div>
  );
}

function Item({ label, children, mono = false }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-medium uppercase tracking-wide text-text-dim">{label}</dt>
      <dd className={`mt-1 text-text-main ${mono ? "font-mono text-xs break-all" : "break-words"}`}>{children}</dd>
    </div>
  );
}

function MatchRow({ m, onOpenVulnerability }: { m: VulnerabilityMatch; onOpenVulnerability?: (id: string) => void }) {
  const routable = onOpenVulnerability && isRoutableVulnerabilityId(m.canonical_id);
  return (
    <li className="space-y-2 px-5 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm font-medium text-text-main">{m.canonical_id}</span>
        {m.source_id !== m.canonical_id && <span className="font-mono text-xs text-text-muted">({m.source.toUpperCase()} {m.source_id})</span>}
        {m.source_id === m.canonical_id && <span className="text-xs text-text-muted">{m.source.toUpperCase()}</span>}
        <MatchClassBadge matchClass={m.match_class} />
        {routable && (
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => onOpenVulnerability!(m.canonical_id)}
                  aria-label={`Open vulnerability ${m.canonical_id}`} icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}>
            Details
          </Button>
        )}
      </div>
      {m.summary && <p className="text-xs text-text-muted whitespace-pre-line break-words">{m.summary}</p>}
      <ReasonChips reasons={m.reasons} />
      {m.fixed_versions.length > 0 && (
        <p className="text-xs text-text-main">Fixed in (OSV): <span className="font-mono">{m.fixed_versions.join(", ")}</span></p>
      )}
      <details className="text-xs">
        <summary className="cursor-pointer text-text-dim hover:text-text-main">Evidence</summary>
        <div className="mt-2"><Evidence match={m} /></div>
      </details>
    </li>
  );
}
