/**
 * Centred confirmation for irreversible or privileged actions (delete a
 * client, revoke an authorization, cancel a scan). Same native <dialog>
 * basis as Drawer. The confirm button receives focus on open so Enter
 * confirms and Escape cancels; while `busy` nothing can dismiss it.
 *
 * Use `requireText` for genuinely destructive actions: the user must type the
 * given word (e.g. the client's name) before Confirm enables.
 */
import { AlertTriangle } from "lucide-react";
import { useEffect, useId, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { Button } from "./Button";
import { Input } from "./FormField";

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  children?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  /** "danger" styles the confirm button red. */
  tone?: "default" | "danger";
  busy?: boolean;
  /** Text the user must type exactly to enable Confirm. */
  requireText?: string;
  /** Hard-disable Confirm (e.g. the server would refuse); Cancel stays available. */
  confirmDisabled?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open, title, children, confirmLabel = "Confirm", cancelLabel = "Cancel", tone = "default", busy = false, requireText, confirmDisabled = false, onConfirm, onCancel,
}: ConfirmDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const [typed, setTyped] = useState("");

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      setTyped("");
      dialog.showModal();
      (requireText ? dialog.querySelector("input") : confirmRef.current)?.focus();
    } else if (!open && dialog.open) dialog.close();
  }, [open, requireText]);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const onCancelEvent = (event: Event) => {
      event.preventDefault();
      if (!busy) onCancel();
    };
    dialog.addEventListener("cancel", onCancelEvent);
    return () => dialog.removeEventListener("cancel", onCancelEvent);
  }, [onCancel, busy]);

  const onBackdropClick = (event: MouseEvent<HTMLDialogElement>) => {
    if (event.target === event.currentTarget && !busy) onCancel();
  };

  const canConfirm = !busy && !confirmDisabled && (!requireText || typed === requireText);
  const confirmClass = tone === "danger" ? "!bg-critical hover:!bg-critical-fg !border-transparent text-white" : "";

  return (
    <dialog ref={ref} aria-labelledby={titleId} role="alertdialog" onClick={onBackdropClick}
            className="m-auto w-[calc(100%-2rem)] max-w-md rounded-card border border-border bg-surface-card p-0 text-text-main shadow-card backdrop:bg-black/60">
      <div className="flex gap-3 px-5 pt-5">
        <div className={`mt-0.5 shrink-0 rounded-lg p-2 ring-1 ring-inset ${tone === "danger" ? "bg-critical/10 text-critical ring-critical/30" : "bg-primary/10 text-primary ring-primary/30"}`}>
          <AlertTriangle className="h-5 w-5" aria-hidden="true" />
        </div>
        <div className="min-w-0 flex-1">
          <h2 id={titleId} className="text-sm font-semibold">{title}</h2>
          {children && <div className="mt-1 text-xs text-text-muted">{children}</div>}
          {requireText && (
            <label className="mt-3 block text-[11px] text-text-dim">
              Type <span className="font-mono text-text-main">{requireText}</span> to confirm
              <Input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false}
                     disabled={busy} className="mt-1" />
            </label>
          )}
        </div>
      </div>
      <div className="flex justify-end gap-2 px-5 py-4">
        <Button size="sm" variant="ghost" onClick={onCancel} disabled={busy}>{cancelLabel}</Button>
        <Button ref={confirmRef} size="sm" variant="primary" onClick={onConfirm} disabled={!canConfirm} className={confirmClass}>
          {busy ? "Working…" : confirmLabel}
        </Button>
      </div>
    </dialog>
  );
}
