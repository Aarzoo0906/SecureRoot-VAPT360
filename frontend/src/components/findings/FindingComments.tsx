/**
 * Analyst comments on a finding (Day 24).
 *
 * Read: every signed-in role. Write: analysts and admins (the backend
 * enforces this; the form is hidden for viewers). Comments are append-only
 * plain text: rendered as React text nodes (never as HTML), oldest first,
 * with author and time. A correction is a new comment.
 */
import { MessageSquare } from "lucide-react";
import { useState, type FormEvent } from "react";
import { errorMessage, useResource } from "../../hooks/useResource";
import { useToast } from "../../hooks/useToast";
import { addComment, listComments, type FindingComment, type Page } from "../../services/findings";
import { formatDateTime } from "../../utils/findings";
import { MAX_COMMENT_LENGTH, normaliseComment } from "../../utils/findingReview";
import { controlClass } from "../ui/FormField";
import { Button } from "../ui/Button";
import { EmptyState, ErrorState, LoadingState } from "../ui/States";

const PAGE = 50;

interface Props {
  findingId: string;
  canComment: boolean;
  onAdded?: () => void;
}

export function FindingComments({ findingId, canComment, onAdded }: Props) {
  const toast = useToast();
  const comments = useResource<Page<FindingComment>>(`comments:${findingId}`, (signal) => listComments(findingId, PAGE, 0, signal));
  const [draft, setDraft] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const checked = normaliseComment(draft);
    if (checked.ok === false) {
      setError(checked.message);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const created = await addComment(findingId, checked.text);
      comments.setData((current) => ({ ...current, items: [...current.items, created], total: current.total + 1 }));
      setDraft("");
      toast.success("Comment added", created.redacted ? "Sensitive values in the text were replaced with [REDACTED]." : undefined);
      onAdded?.();
    } catch (err) {
      const message = errorMessage(err);
      setError(message);
      toast.error("Comment not saved", message);
    } finally {
      setBusy(false);
    }
  };

  const loadMore = async () => {
    if (comments.state.kind !== "ready") return;
    setLoadingMore(true);
    try {
      const next = await listComments(findingId, PAGE, comments.state.data.items.length);
      comments.setData((current) => ({ ...current, items: [...current.items, ...next.items], total: next.total }));
    } catch (err) {
      toast.error("Could not load more comments", errorMessage(err));
    } finally {
      setLoadingMore(false);
    }
  };

  const state = comments.state;
  const length = draft.length;

  return (
    <section aria-labelledby={`comments-${findingId}`} className="space-y-2">
      <h4 id={`comments-${findingId}`} className="flex items-center gap-1.5 text-xs font-semibold text-text-main">
        <MessageSquare className="h-3.5 w-3.5" aria-hidden="true" />
        Analyst comments{state.kind === "ready" ? ` (${state.data.total})` : ""}
      </h4>

      {state.kind === "loading" && <LoadingState compact>Loading comments…</LoadingState>}
      {state.kind === "error" && <ErrorState inline message={state.message} onRetry={comments.reload} />}
      {state.kind === "ready" && state.data.items.length === 0 && (
        <EmptyState>No analyst comments yet.</EmptyState>
      )}
      {state.kind === "ready" && state.data.items.length > 0 && (
        <ol className="space-y-2">
          {state.data.items.map((c) => (
            <li key={c.id} className="rounded-lg border border-border px-3 py-2">
              <p className="text-[11px] text-text-dim">
                <span className="text-text-muted">{c.author_name ?? c.author_email ?? "Removed user"}</span>
                {c.author_name && c.author_email ? ` · ${c.author_email}` : ""} · <time dateTime={c.created_at}>{formatDateTime(c.created_at)}</time>
              </p>
              {/* Plain text only: React escapes it; line breaks are preserved by CSS. */}
              <p className="mt-1 whitespace-pre-wrap break-words text-xs text-text-main">{c.body}</p>
            </li>
          ))}
        </ol>
      )}
      {state.kind === "ready" && state.data.items.length < state.data.total && (
        <Button size="sm" variant="ghost" onClick={loadMore} disabled={loadingMore}>
          {loadingMore ? "Loading…" : `Show more (${state.data.total - state.data.items.length})`}
        </Button>
      )}

      {canComment ? (
        <form onSubmit={submit} className="space-y-1.5" noValidate>
          <label className="sr-only" htmlFor={`comment-${findingId}`}>Add a comment</label>
          <textarea
            id={`comment-${findingId}`}
            value={draft}
            onChange={(e) => { setDraft(e.target.value); if (error) setError(null); }}
            rows={3}
            maxLength={MAX_COMMENT_LENGTH + 200}
            placeholder="Record an observation: reproduction steps, impact, false-positive reasoning… (plain text; never paste secrets)"
            aria-invalid={error ? true : undefined}
            aria-describedby={`comment-help-${findingId}`}
            className={`${controlClass} w-full`}
          />
          <div className="flex items-center justify-between gap-2">
            <span id={`comment-help-${findingId}`}
                  className={`text-[11px] ${length > MAX_COMMENT_LENGTH ? "text-critical-fg" : "text-text-dim"}`}>
              {length}/{MAX_COMMENT_LENGTH} · comments cannot be edited or deleted
            </span>
            <Button type="submit" size="sm" variant="primary" disabled={busy || !draft.trim()}>
              {busy ? "Saving…" : "Add comment"}
            </Button>
          </div>
          {error && <p role="alert" className="text-[11px] text-critical-fg">{error}</p>}
        </form>
      ) : (
        <p className="text-[11px] text-text-dim">Viewers can read comments; analysts and admins add them.</p>
      )}
    </section>
  );
}
