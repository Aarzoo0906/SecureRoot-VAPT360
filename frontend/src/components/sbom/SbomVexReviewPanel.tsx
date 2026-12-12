/**
 * Analyst review of one (vulnerability, component) pair (Phase 2B).
 *
 * Shows the Phase 2A match, every applicable VEX statement (newest per
 * publisher first, older ones marked superseded), conflicts, the reasons a
 * review is required and the server's explanation. Admins and analysts record
 * a decision (status, justification, comment, evidence, remediation, and
 * whether a specific statement is accepted or rejected), change it with
 * optimistic concurrency (expected version) and reopen it; every change is
 * kept in the append-only history. Viewers see everything read-only.
 *
 * Trust policy (corrective task M1): imported statements are advisory
 * ("Imported / unverified") and never become the effective status. "Accept"
 * and "Reject" only prefill the form; nothing changes until the analyst
 * records the decision. Accepting adopts the statement's status (the server
 * refuses another status); rejecting needs the analyst's own status.
 */
import { History, RotateCcw, Save } from "lucide-react";
import { useState } from "react";
import { useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { ApiError } from "../../services/api";
import {
  createVexDecision, getVexDecisionHistory, reopenVexDecision, updateVexDecision, type VexDecision, type VexPair,
} from "../../services/sbomVex";
import {
  componentLabel, decisionBody, EMPTY_DECISION_FORM, vexWhen as when, isDecisionTarget, JUSTIFICATION_LABELS, JUSTIFICATIONS, justificationLabel, refusalCode,
  STATUS_VIEW, validateDecision, VEX_MAX_TEXT, VEX_STATUSES, vexErrorMessage, type DecisionForm,
} from "../../utils/sbomVex";
import { MatchClassBadge } from "./SbomVulnerabilityCommon";
import {
  PairExplanation, ProvenanceNote, ReviewReasons, ReviewStateBadge, SourceBadge, StatementReviewBadge, VexStatusBadge,
} from "./SbomVexCommon";
import { Button } from "../ui/Button";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Drawer } from "../ui/Drawer";
import { FormField, Select, Textarea } from "../ui/FormField";
import { ReadOnlyBadge } from "../ui/ReadOnlyBadge";

interface Props {
  projectId: string;
  pair: VexPair | null;
  canWrite: boolean;
  onClose: () => void;
  /** A decision was created, changed or reopened: reload the list. */
  onChanged: () => void;
}

const STATUS_OPTIONS = VEX_STATUSES.map((s) => ({ value: s, label: STATUS_VIEW[s].label }));
const JUSTIFICATION_OPTIONS = JUSTIFICATIONS.map((j) => ({ value: j, label: JUSTIFICATION_LABELS[j] }));

const formFrom = (d: VexDecision | null): DecisionForm => d ? {
  status: d.status, justification: (JUSTIFICATIONS as readonly string[]).includes(d.justification ?? "") ? d.justification as DecisionForm["justification"] : "",
  comment: d.comment ?? "", evidence: d.evidence_refs.join("\n"), remediation: d.remediation ?? "", statementId: d.statement_id ?? "",
  verdict: d.statement_verdict ?? "",
} : EMPTY_DECISION_FORM;

export function SbomVexReviewPanel({ projectId, pair, canWrite, onClose, onChanged }: Props) {
  return (
    <Drawer open={pair !== null} onClose={onClose} size="lg" title={pair ? `${pair.canonical_id} · ${componentLabel(pair.component, pair.identity_key)}` : "Review"}
            description="VEX statements, the automated match and the analyst decision for this vulnerability and component.">
      {pair && <ReviewBody key={`${pair.canonical_id}:${pair.identity_key}:${pair.decision?.version ?? 0}`} projectId={projectId} pair={pair}
                           canWrite={canWrite} onChanged={onChanged} />}
    </Drawer>
  );
}

function ReviewBody({ projectId, pair, canWrite, onChanged }: { projectId: string; pair: VexPair; canWrite: boolean; onChanged: () => void }) {
  const toast = useToast();
  const decision = pair.decision;
  const [form, setForm] = useState<DecisionForm>(() => formFrom(decision));
  const [submitted, setSubmitted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reopening, setReopening] = useState(false);
  const [reopenComment, setReopenComment] = useState("");
  const errors = submitted ? validateDecision(form) : {};
  const set = (change: Partial<DecisionForm>) => setForm((f) => ({ ...f, ...change }));
  const history = useResource(`vex-history:${decision?.id ?? ""}:${decision?.version ?? 0}`,
                              (signal) => getVexDecisionHistory(projectId, decision!.id, signal), { enabled: decision !== null });

  const fail = (e: unknown) => setError(vexErrorMessage(e instanceof ApiError ? (refusalCode(e.raw) ?? e.status) : null));

  const save = async () => {
    setSubmitted(true);
    setError(null);
    if (Object.keys(validateDecision(form)).length || !isDecisionTarget(pair.canonical_id, pair.identity_key)) return;
    setSaving(true);
    try {
      if (decision) await updateVexDecision(projectId, decision.id, decision.version, decisionBody(form));
      else await createVexDecision(projectId, pair.canonical_id, pair.identity_key, decisionBody(form));
      toast.success(decision ? "Decision updated" : "Decision recorded");
      onChanged();
    } catch (e) {
      fail(e);
    } finally {
      setSaving(false);
    }
  };

  const reopen = async () => {
    if (!decision) return;
    setSaving(true);
    setError(null);
    try {
      await reopenVexDecision(projectId, decision.id, decision.version, reopenComment || null);
      setReopening(false);
      toast.success("Decision reopened");
      onChanged();
    } catch (e) {
      setReopening(false);
      fail(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      <section aria-label="Summary" className="space-y-2">
        <dl className="grid gap-x-4 gap-y-2 text-xs sm:grid-cols-[max-content_1fr]">
          <dt className="text-text-dim">Automated match (Phase 2A)</dt>
          <dd>{pair.match_class ? <MatchClassBadge matchClass={pair.match_class} /> : <span className="text-text-muted">No automated match</span>}</dd>
          <dt className="text-text-dim">Review state</dt>
          <dd><ReviewStateBadge state={pair.review_state} /></dd>
          <dt className="text-text-dim">Stated VEX status (advisory)</dt>
          <dd className="flex flex-wrap items-center gap-2"><VexStatusBadge status={pair.vex_status} />
            {pair.conflict && <span className="text-warning-fg">Publishers disagree</span>}</dd>
          <dt className="text-text-dim">Effective status</dt>
          <dd className="flex flex-wrap items-center gap-2"><VexStatusBadge status={pair.effective_status} /><SourceBadge source={pair.effective_source} /></dd>
          {pair.component?.purl && <><dt className="text-text-dim">Package URL</dt><dd className="font-mono break-all text-text-main">{pair.component.purl}</dd></>}
        </dl>
        <ReviewReasons reasons={pair.review_reasons} />
        <PairExplanation pair={pair} />
      </section>

      <section aria-label="VEX statements" className="space-y-2">
        <h3 className="text-sm font-semibold text-text-main">VEX statements ({pair.statements.length})</h3>
        <ProvenanceNote compact />
        {pair.statements.length === 0 ? <p className="text-xs text-text-muted">No applicable VEX statement.</p> : (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {pair.statements.map((s) => (
              <li key={s.id} className="flex flex-col gap-1 px-3 py-2 text-xs sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0 space-y-0.5">
                  <p className="flex flex-wrap items-center gap-2">
                    <VexStatusBadge status={s.status} />
                    <StatementReviewBadge review={s.review} />
                    <span className="break-words text-text-main">{s.publisher}</span>
                    {s.superseded_by_newer && <span className="text-text-dim">older statement of this publisher</span>}
                  </p>
                  <p className="text-text-muted">{justificationLabel(s.justification)} · effective {when(s.effective_at)} · imported {when(s.imported_at)}</p>
                </div>
                {canWrite && (
                  <div className="flex shrink-0 gap-1.5">
                    <Button size="sm" variant="secondary" aria-label={`Accept statement from ${s.publisher}`}
                            onClick={() => set({ statementId: s.id, verdict: "accepted", status: s.status,
                                                 justification: (JUSTIFICATIONS as readonly string[]).includes(s.justification ?? "")
                                                   ? s.justification as DecisionForm["justification"] : "" })}>Accept</Button>
                    <Button size="sm" variant="ghost" aria-label={`Reject statement from ${s.publisher}`}
                            onClick={() => set({ statementId: s.id, verdict: "rejected", status: "" })}>Reject</Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {decision && (
        <section aria-label="Current decision" className="space-y-1 rounded-lg border border-border bg-surface-raised/40 p-3 text-xs">
          <p className="flex flex-wrap items-center gap-2 font-medium text-text-main">
            Analyst decision v{decision.version}: <VexStatusBadge status={decision.status} />
            {decision.state === "reopened" && <span className="text-warning-fg">Reopened</span>}
          </p>
          <p className="text-text-muted">{justificationLabel(decision.justification)} · updated {when(decision.updated_at)}</p>
          {decision.comment && <p className="whitespace-pre-line break-words text-text-main">{decision.comment}</p>}
          {decision.remediation && <p className="break-words text-text-muted">Remediation: {decision.remediation}</p>}
          {decision.evidence_refs.length > 0 && (
            <ul className="list-inside list-disc text-text-muted">{decision.evidence_refs.map((r) => <li key={r} className="break-all">{r}</li>)}</ul>
          )}
          {decision.statement_verdict && <p className="text-text-muted">Statement {decision.statement_verdict}.</p>}
        </section>
      )}

      {canWrite ? (
        <section aria-label="Decision" className="space-y-3">
          <h3 className="text-sm font-semibold text-text-main">{decision ? "Change the decision" : "Record a decision"}</h3>
          <div className="grid gap-3 sm:grid-cols-2">
            <FormField label="Status" required error={errors.status}>
              {(field) => <Select {...field} value={form.status} placeholder="Choose a status" options={STATUS_OPTIONS} onChange={(v) => set({ status: v })} />}
            </FormField>
            <FormField label="Justification" error={errors.justification}>
              {(field) => <Select {...field} value={form.justification} placeholder="None" options={JUSTIFICATION_OPTIONS} onChange={(v) => set({ justification: v })} />}
            </FormField>
          </div>
          {form.statementId && (
            <FormField label="Selected statement" error={errors.verdict}>
              {(field) => (
                <div className="flex flex-wrap items-center gap-2">
                  <Select {...field} value={form.verdict} options={[{ value: "accepted", label: "Accept the statement" }, { value: "rejected", label: "Reject the statement" }]}
                          onChange={(v) => set({ verdict: v, ...(v === "accepted" ? { status: pair.statements.find((x) => x.id === form.statementId)?.status ?? form.status } : {}) })} />
                  <Button size="sm" variant="ghost" onClick={() => set({ statementId: "", verdict: "" })}>Clear</Button>
                </div>
              )}
            </FormField>
          )}
          <FormField label="Comment" error={errors.comment} hint="Why this status applies to this component in this project.">
            {(field) => <Textarea {...field} value={form.comment} maxLength={VEX_MAX_TEXT} onChange={(e) => set({ comment: e.target.value })} />}
          </FormField>
          <FormField label="Evidence" error={errors.evidence} hint="One reference per line: ticket ids or http(s) links (at most 20). Links are not opened by the platform.">
            {(field) => <Textarea {...field} value={form.evidence} rows={2} onChange={(e) => set({ evidence: e.target.value })} />}
          </FormField>
          <FormField label="Remediation" error={errors.remediation}>
            {(field) => <Textarea {...field} value={form.remediation} rows={2} maxLength={VEX_MAX_TEXT} onChange={(e) => set({ remediation: e.target.value })} />}
          </FormField>
          {error && <p role="alert" className="text-xs text-critical-fg">{error}</p>}
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="primary" onClick={save} disabled={saving} icon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}>
              {saving ? "Saving…" : decision ? "Save changes" : "Record decision"}
            </Button>
            {decision && decision.state === "decided" && (
              <Button size="sm" variant="secondary" onClick={() => setReopening(true)} disabled={saving}
                      icon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}>Reopen</Button>
            )}
          </div>
        </section>
      ) : (
        <p className="flex items-center gap-2 text-xs text-text-muted"><ReadOnlyBadge /> Only admins and analysts record decisions.</p>
      )}

      {decision && (
        <section aria-label="Decision history" className="space-y-2">
          <h3 className="flex items-center gap-1.5 text-sm font-semibold text-text-main"><History className="h-4 w-4" aria-hidden="true" />History</h3>
          {history.data ? (
            <ol className="space-y-1 text-xs">
              {history.data.events.map((e) => (
                <li key={e.version} className="flex flex-wrap items-center gap-2 text-text-muted">
                  <span className="font-mono text-text-dim">v{e.version}</span>
                  <span className="capitalize text-text-main">{e.action}</span>
                  <VexStatusBadge status={e.status} />
                  <span>{when(e.created_at)}</span>
                  {e.comment && <span className="break-words">— {e.comment}</span>}
                </li>
              ))}
            </ol>
          ) : <p className="text-xs text-text-muted">{history.state.kind === "error" ? "History could not be loaded." : "Loading history…"}</p>}
        </section>
      )}

      <ConfirmDialog open={reopening} title="Reopen this decision?" confirmLabel="Reopen" busy={saving} onConfirm={reopen} onCancel={() => setReopening(false)}>
        <p>The decision stops being the effective status until an analyst decides again. The history keeps every version.</p>
        <FormField label="Reason (optional)" className="mt-3">
          {(field) => <Textarea {...field} value={reopenComment} maxLength={VEX_MAX_TEXT} onChange={(e) => setReopenComment(e.target.value)} />}
        </FormField>
      </ConfirmDialog>
    </div>
  );
}
