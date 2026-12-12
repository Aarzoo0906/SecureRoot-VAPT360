/**
 * VEX cards on the vulnerability and component detail screens (Phase 2B),
 * rendered by App.tsx only while the "sbom-vex" module is enabled.
 *
 * VulnerabilityVexCard: catalogue intelligence for the identifier (aliases by
 * kind, each source's status, dates and score, conflicting source data and
 * the catalogue snapshot time) and this project's VEX status per component.
 * ComponentVexCard: every VEX statement that applies to the component and
 * the reconciled status per vulnerability. Review happens on the VEX page.
 */
import { ShieldCheck } from "lucide-react";
import { useResource } from "../../hooks/useResource";
import { ApiError } from "../../services/api";
import { getComponentVex, getVulnerabilityVex, type Intelligence, type VexPair } from "../../services/sbomVex";
import { componentLabel, justificationLabel, vexWhen as when } from "../../utils/sbomVex";
import { ProvenanceNote, ReviewReasons, ReviewStateBadge, SourceBadge, VexStatusBadge } from "./SbomVexCommon";
import { Button } from "../ui/Button";
import { Card, CardHeader } from "../ui/Card";
import { ResourceState } from "../ui/States";

const CONFLICT_TEXT: Record<string, string> = {
  source_status_disagreement: "Sources disagree on whether this record is active, withdrawn or rejected.",
  severity_disagreement: "Sources give CVSS base scores that differ by 2.0 or more.",
  multiple_cve_identifiers: "The identifiers point to more than one CVE.",
};

const notFound = (state: { kind: string; error?: unknown }) =>
  state.kind === "error" && state.error instanceof ApiError && state.error.status === 404;

function PairRows({ pairs, label }: { pairs: VexPair[]; label: (p: VexPair) => string }) {
  if (!pairs.length) return <p className="text-xs text-text-muted">No automated match or applicable VEX statement.</p>;
  return (
    <ul className="divide-y divide-border rounded-lg border border-border text-xs">
      {pairs.map((p) => (
        <li key={`${p.canonical_id}|${p.identity_key}`} className="space-y-1 px-3 py-2">
          <p className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-text-main">{label(p)}</span>
            {p.conflict ? <span className="text-warning-fg">Conflicting statements</span> : <VexStatusBadge status={p.vex_status} />}
            <span className="text-text-dim">→</span>
            <VexStatusBadge status={p.effective_status} /><SourceBadge source={p.effective_source} /><ReviewStateBadge state={p.review_state} />
          </p>
          <ReviewReasons reasons={p.review_reasons} />
        </li>
      ))}
    </ul>
  );
}

function IntelligenceBlock({ intel }: { intel: Intelligence }) {
  const ids = Object.entries(intel.identifiers).filter(([, v]) => v.length);
  return (
    <section aria-label="Vulnerability intelligence" className="space-y-2 text-xs">
      <h4 className="text-sm font-semibold text-text-main">Intelligence</h4>
      {ids.length > 0 && (
        <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[max-content_1fr]">
          {ids.map(([kind, values]) => (
            <div key={kind} className="contents">
              <dt className="uppercase text-text-dim">{kind}</dt>
              <dd className="font-mono break-all text-text-main">{values.join(", ")}</dd>
            </div>
          ))}
        </dl>
      )}
      {intel.sources.length > 0 && (
        <ul className="space-y-0.5 text-text-muted">
          {intel.sources.map((s, i) => (
            <li key={i}>
              {String(s.source ?? "").toUpperCase()} {String(s.source_id ?? "")} · {String(s.status ?? "")}
              {s.modified_at ? ` · modified ${when(String(s.modified_at))}` : ""}
              {typeof s.max_cvss_score === "number" ? ` · CVSS ${s.max_cvss_score.toFixed(1)}` : ""}
            </li>
          ))}
        </ul>
      )}
      {intel.conflicts.length > 0 && (
        <ul className="space-y-0.5 text-warning-fg" aria-label="Conflicting source data">
          {intel.conflicts.map((c, i) => <li key={i}>{CONFLICT_TEXT[String(c.code)] ?? String(c.code)}</li>)}
        </ul>
      )}
      <p className="text-text-dim">
        Latest source import {when(intel.latest_source_import_at)} · catalogue synchronised {when(intel.catalogue_snapshot_at)}
      </p>
    </section>
  );
}

export function VulnerabilityVexCard({ projectId, vulnId, onReview }: { projectId: string; vulnId: string; onReview: () => void }) {
  const data = useResource(`vex-vuln:${projectId}:${vulnId}`, (signal) => getVulnerabilityVex(vulnId, projectId, signal));
  return (
    <div data-testid="vex-vulnerability-card"><Card className="overflow-hidden">
      <CardHeader title="VEX and analyst decisions" description="Statements from imported VEX documents and analyst decisions for this project."
                  action={<Button size="sm" variant="secondary" onClick={onReview} icon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}>Review in VEX</Button>} />
      <div className="p-5">{notFound(data.state) ? <p className="text-xs text-text-muted">No VEX statement or automated match for {vulnId} in this project.</p> : (
        <ResourceState state={data.state} onRetry={data.reload}>
          {(v) => (
            <div className="space-y-4">
              <PairRows pairs={v.pairs} label={(p) => componentLabel(p.component, p.identity_key)} />
              {v.statements.length > 0 && <ProvenanceNote compact />}
              <IntelligenceBlock intel={v.intelligence} />
            </div>
          )}
        </ResourceState>
      )}</div>
    </Card></div>
  );
}

export function ComponentVexCard({ projectId, identityKey, onReview }: { projectId: string; identityKey: string; onReview: () => void }) {
  const data = useResource(`vex-component:${projectId}:${identityKey}`, (signal) => getComponentVex(identityKey, projectId, signal));
  return (
    <div data-testid="vex-component-card"><Card className="overflow-hidden">
      <CardHeader title="VEX" description="VEX statements that name this exact component version, and the reconciled status per vulnerability."
                  action={<Button size="sm" variant="secondary" onClick={onReview} icon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}>Open VEX review</Button>} />
      <div className="p-5">{notFound(data.state) ? <p className="text-xs text-text-muted">This component is not part of this project's SBOMs.</p> : (
        <ResourceState state={data.state} onRetry={data.reload}>
          {(v) => (
            <div className="space-y-3">
              <PairRows pairs={v.pairs} label={(p) => p.canonical_id} />
              {v.statements.length > 0 && (
                <>
                  <ul className="space-y-1 text-xs">
                    {v.statements.map((s) => (
                      <li key={s.id} className="flex flex-wrap items-center gap-2 text-text-muted">
                        <span className="font-mono text-text-main">{s.canonical_id}</span><VexStatusBadge status={s.status} />
                        <span>{justificationLabel(s.justification)}</span><span>· {s.document_author ?? "No author stated"}</span>
                      </li>
                    ))}
                  </ul>
                  <ProvenanceNote compact />
                </>
              )}
            </div>
          )}
        </ResourceState>
      )}</div>
    </Card></div>
  );
}
