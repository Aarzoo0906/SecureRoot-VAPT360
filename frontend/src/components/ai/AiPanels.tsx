/**
 * AI assistant controls (2026-12-11). Rendered only while the backend advertises the "ai-assistant" module.
 *
 * Safety in the UI:
 *  - every answer is labelled "AI-generated" with its model and the backend's verification disclaimer;
 *  - answers are rendered as React text nodes (never HTML), so model output cannot inject markup or scripts;
 *  - CVE/CWE identifiers the model introduced (not present in the data sent) are listed as a warning;
 *  - the AI is advisory only: nothing here changes a finding, status, role or scan.
 * States: idle, loading, answer, "nothing recorded", not configured, unavailable, rate limited, timeout,
 * invalid input, not permitted, session expired.
 */
import { AlertTriangle, Bot, Download, Sparkles, Wrench } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useAiAssistant } from "../../hooks/useAiAssistant";
import { attackPathAnalysis, executiveSummary, explainFinding, remediateFinding, summariseFindings } from "../../services/ai";
import { FEATURE_LABEL, answerAsMarkdown, describeAiError, provenance, type AiAnswer, type AiErrorView, type AiFeature } from "../../utils/ai";
import { formatDateTime } from "../../utils/findings";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { EmptyState, LoadingState } from "../ui/States";

type Run =
  | { kind: "idle" }
  | { kind: "loading"; feature: AiFeature }
  | { kind: "answer"; answer: AiAnswer }
  | { kind: "error"; feature: AiFeature; view: AiErrorView };

function useAiRun() {
  const [run, setRun] = useState<Run>({ kind: "idle" });
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const start = async (feature: AiFeature, call: (signal: AbortSignal) => Promise<AiAnswer>) => {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setRun({ kind: "loading", feature });
    try {
      const answer = await call(current.signal);
      if (!current.signal.aborted) setRun({ kind: "answer", answer });
    } catch (error) {
      if (!current.signal.aborted) setRun({ kind: "error", feature, view: describeAiError(error) });
    }
  };
  return { run, start };
}

export function AiAnswerView({ answer }: { answer: AiAnswer }) {
  if (answer.empty) {
    return (
      <div className="space-y-1" data-ai-state="empty">
        <EmptyState compact title="Nothing to analyse">{answer.content}</EmptyState>
      </div>
    );
  }
  return (
    <div className="space-y-2" data-ai-state="answer">
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-text-dim">
        <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2 py-0.5 font-medium text-primary">
          <Sparkles className="h-3 w-3" aria-hidden="true" />AI-generated
        </span>
        <span>{provenance(answer)} · <time dateTime={answer.generated_at}>{formatDateTime(answer.generated_at)}</time></span>
      </div>
      {answer.truncated && (
        <p role="status" className="flex items-center gap-1.5 text-[11px] text-medium-fg">
          <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />The answer reached its length limit and is incomplete.
        </p>
      )}
      {answer.unverified_identifiers.length > 0 && (
        <p role="status" className="flex items-start gap-1.5 text-[11px] text-medium-fg">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Not found in the recorded data, verify before use: {answer.unverified_identifiers.join(", ")}</span>
        </p>
      )}
      {/* Plain text only: React escapes it; line breaks are preserved by CSS. */}
      <div className="max-h-[28rem] overflow-y-auto rounded-lg border border-border bg-surface-base/40 px-3 py-2">
        <p className="whitespace-pre-wrap break-words text-xs leading-relaxed text-text-main">{answer.content}</p>
      </div>
      <p className="text-[11px] italic text-text-dim">{answer.disclaimer}</p>
    </div>
  );
}

function AiErrorNote({ view, onRetry }: { view: AiErrorView; onRetry?: () => void }) {
  return (
    <div role="alert" data-ai-state={view.kind}
         className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical-fg">
      <span className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span><span className="font-medium">{view.title}.</span> {view.message}</span>
      </span>
      {view.retryable && onRetry && <Button size="sm" variant="ghost" onClick={onRetry}>Try again</Button>}
    </div>
  );
}

function RunBody({ run, retry }: { run: Run; retry: () => void }) {
  if (run.kind === "loading") return <LoadingState compact>{FEATURE_LABEL[run.feature]}: waiting for the AI model…</LoadingState>;
  if (run.kind === "error") return <AiErrorNote view={run.view} onRetry={retry} />;
  if (run.kind === "answer") return <AiAnswerView answer={run.answer} />;
  return null;
}

function Unavailable({ canUse, configured, reason }: { canUse: boolean; configured: boolean | null; reason: string | null }) {
  if (!canUse) return <p className="text-[11px] text-text-dim">Analysts and organisation admins can use the AI assistant.</p>;
  if (configured === false) {
    return <p data-ai-state="not_configured" className="text-[11px] text-text-dim">AI assistant not configured on the server{reason ? `: ${reason.replace(/^The AI assistant is not configured: /, "")}` : "."}</p>;
  }
  return null;
}

/** Finding detail: "Explain with AI" and "AI remediation". */
export function AiFindingAssist({ findingId }: { findingId: string }) {
  const ai = useAiAssistant();
  const { run, start } = useAiRun();
  const [last, setLast] = useState<AiFeature>("explain");
  if (!ai.enabled) return null;
  const usable = ai.canUse && ai.configured !== false;
  const go = (feature: "explain" | "remediation") => {
    setLast(feature);
    void start(feature, (signal) => (feature === "explain" ? explainFinding(findingId, signal) : remediateFinding(findingId, signal)));
  };
  const busy = run.kind === "loading";
  return (
    <section aria-labelledby={`ai-${findingId}`} className="space-y-2 rounded-lg border border-border px-3 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 id={`ai-${findingId}`} className="flex items-center gap-1.5 text-xs font-semibold text-text-main">
          <Bot className="h-3.5 w-3.5" aria-hidden="true" />AI assistant
        </h4>
        {usable && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => go("explain")} disabled={busy} icon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}>
              Explain with AI
            </Button>
            <Button size="sm" onClick={() => go("remediation")} disabled={busy} icon={<Wrench className="h-3.5 w-3.5" aria-hidden="true" />}>
              AI remediation
            </Button>
          </div>
        )}
      </div>
      <Unavailable canUse={ai.canUse} configured={ai.configured} reason={ai.reason} />
      {run.kind === "idle" && usable && (
        <p className="text-[11px] text-text-dim">Advisory only: the AI reads this finding's recorded data and cannot change it.</p>
      )}
      <RunBody run={run} retry={() => go(last === "remediation" ? "remediation" : "explain")} />
    </section>
  );
}

/** Findings page (technical summary) and Dashboard (executive summary). */
export function AiSummaryPanel({ feature, projectId, projectName }: {
  feature: "finding_summary" | "executive_summary"; projectId: string | null; projectName: string | null;
}) {
  const ai = useAiAssistant();
  // Callers key this panel by project, so an answer is never shown for a different scope.
  const { run, start } = useAiRun();
  if (!ai.enabled) return null;
  const usable = ai.canUse && ai.configured !== false;
  const go = () => void start(feature, (signal) =>
    feature === "finding_summary" ? summariseFindings(projectId, signal) : executiveSummary(projectId, signal));
  const scope = projectId ? (projectName ?? "the selected project") : "all projects you can access";
  return (
    <Card>
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-3">
        <div className="min-w-0">
          <h3 className="flex items-center gap-1.5 text-sm font-semibold text-text-main">
            <Sparkles className="h-4 w-4 text-primary" aria-hidden="true" />{FEATURE_LABEL[feature]}
          </h3>
          <p className="mt-0.5 text-xs text-text-muted">
            {feature === "executive_summary"
              ? "A plain-language overview of the recorded findings for leadership"
              : "A technical summary of the recorded findings for the security team"} · scope: {scope}
          </p>
        </div>
        {usable && (
          <Button size="sm" variant={run.kind === "answer" ? "ghost" : "primary"} onClick={go} disabled={run.kind === "loading"}
                  icon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}>
            {run.kind === "answer" ? "Regenerate" : feature === "executive_summary" ? "Generate summary" : "Summarise with AI"}
          </Button>
        )}
      </header>
      <div className="space-y-2 px-5 py-3">
        <Unavailable canUse={ai.canUse} configured={ai.configured} reason={ai.reason} />
        {run.kind === "idle" && usable && (
          <p className="text-[11px] text-text-dim">Generated on request from the findings recorded on the platform. Advisory only; verify before sharing.</p>
        )}
        <RunBody run={run} retry={go} />
      </div>
    </Card>
  );
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/markdown;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** Attack-path map card: AI-written attack-path and vulnerability analysis of the project, downloadable as Markdown. */
export function AiAttackPathAnalysis({ projectId, projectName, mapSummary }: { projectId: string; projectName: string | null; mapSummary: string }) {
  const ai = useAiAssistant();
  const { run, start } = useAiRun();
  if (!ai.enabled) {
    return <p className="border-t border-border pt-3 text-[11px] text-text-dim">AI attack-path analysis is off: the AI assistant module is not enabled on this server.</p>;
  }
  const usable = ai.canUse && ai.configured !== false;
  const go = () => void start("attack_path", (signal) => attackPathAnalysis(projectId, signal));
  const answer = run.kind === "answer" && !run.answer.empty ? run.answer : null;
  const save = () => {
    if (!answer) return;
    const scope = projectName ?? "selected project";
    download(`attack-path-analysis-${scope.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "project"}.md`,
      answerAsMarkdown(answer, `Attack-path and vulnerability analysis: ${scope}`, [mapSummary ? `Attack path map: ${mapSummary}` : ""]));
  };
  return (
    <section aria-label="AI attack-path analysis" className="space-y-2 border-t border-border pt-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="flex items-center gap-1.5 text-xs font-semibold text-text-main">
          <Sparkles className="h-3.5 w-3.5 text-primary" aria-hidden="true" />{FEATURE_LABEL.attack_path}
        </h4>
        {usable && (
          <div className="flex flex-wrap gap-2">
            {answer && <Button size="sm" variant="ghost" onClick={save} icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}>Download (.md)</Button>}
            <Button size="sm" variant={run.kind === "answer" ? "ghost" : "primary"} onClick={go} disabled={run.kind === "loading"}
                    icon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}>
              {run.kind === "answer" ? "Regenerate" : "Analyse paths with AI"}
            </Button>
          </div>
        )}
      </div>
      <Unavailable canUse={ai.canUse} configured={ai.configured} reason={ai.reason} />
      {run.kind === "idle" && usable && (
        <p className="text-[11px] text-text-dim">
          Writes likely attack paths, a vulnerability analysis and remediation priorities from the recorded findings. Advisory only: every path is a
          hypothesis for an analyst to verify, and asset host names and addresses are not sent to the model.
        </p>
      )}
      <RunBody run={run} retry={go} />
    </section>
  );
}
