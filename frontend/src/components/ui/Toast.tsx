/**
 * Toast notifications: short confirmations ("Client created") and non-blocking
 * failures. One provider at the app root; any component calls
 *
 *   const toast = useToast();
 *   toast.success("Asset saved");
 *   toast.error(errorMessage(err));
 *
 * Toasts stack bottom-right (bottom-centre on phones), auto-dismiss after
 * 5 s (errors 8 s), pause while hovered, and can be closed with their button.
 * The region is `aria-live="polite"`, so screen readers announce them without
 * stealing focus.
 */
import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { useCallback, useMemo, useRef, useState, type ReactNode } from "react";
import { ToastContext, type ToastApi, type ToastTone } from "../../hooks/useToast";

interface Toast {
  id: number;
  tone: ToastTone;
  message: string;
  /** Optional second line (e.g. the server's detail). */
  detail?: string;
}

const DURATION: Record<ToastTone, number> = { success: 5000, info: 5000, error: 8000 };
const MAX_VISIBLE = 4;

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());
  const nextId = useRef(1);

  const dismiss = useCallback((id: number) => {
    const timer = timers.current.get(id);
    if (timer) clearTimeout(timer);
    timers.current.delete(id);
    setToasts((current) => current.filter((t) => t.id !== id));
  }, []);

  const schedule = useCallback((toast: Toast) => {
    timers.current.set(toast.id, setTimeout(() => dismiss(toast.id), DURATION[toast.tone]));
  }, [dismiss]);

  const push = useCallback((tone: ToastTone, message: string, detail?: string) => {
    const toast: Toast = { id: nextId.current++, tone, message, detail };
    setToasts((current) => [...current.slice(-(MAX_VISIBLE - 1)), toast]);
    schedule(toast);
  }, [schedule]);

  const api = useMemo<ToastApi>(() => ({
    push,
    success: (m, d) => push("success", m, d),
    error: (m, d) => push("error", m, d),
    info: (m, d) => push("info", m, d),
    dismiss,
  }), [push, dismiss]);

  const pause = (id: number) => {
    const timer = timers.current.get(id);
    if (timer) clearTimeout(timer);
  };
  const resume = (toast: Toast) => schedule(toast);

  return (
    <ToastContext.Provider value={api}>
      {children}
      <div aria-live="polite" aria-atomic="false"
           className="pointer-events-none fixed inset-x-0 bottom-4 z-50 flex flex-col items-center gap-2 px-4 sm:inset-x-auto sm:right-4 sm:items-end">
        {toasts.map((toast) => <ToastCard key={toast.id} toast={toast} onDismiss={dismiss} onPause={pause} onResume={resume} />)}
      </div>
    </ToastContext.Provider>
  );
}

const toneClass: Record<ToastTone, string> = {
  success: "border-success/40 text-success-fg",
  error: "border-critical/40 text-critical-fg",
  info: "border-primary/40 text-primary-fg",
};
const toneIcon: Record<ToastTone, ReactNode> = {
  success: <CheckCircle2 className="h-4 w-4 text-success-fg" aria-hidden="true" />,
  error: <AlertTriangle className="h-4 w-4 text-critical" aria-hidden="true" />,
  info: <Info className="h-4 w-4 text-primary" aria-hidden="true" />,
};

function ToastCard({ toast, onDismiss, onPause, onResume }: {
  toast: Toast; onDismiss: (id: number) => void; onPause: (id: number) => void; onResume: (toast: Toast) => void;
}) {
  return (
    <div role={toast.tone === "error" ? "alert" : "status"}
         onMouseEnter={() => onPause(toast.id)} onMouseLeave={() => onResume(toast)}
         className={`pointer-events-auto flex w-full max-w-sm items-start gap-2 rounded-lg border bg-surface-card px-3 py-2 text-xs shadow-card ${toneClass[toast.tone]}`}>
      <span className="mt-0.5">{toneIcon[toast.tone]}</span>
      <div className="min-w-0 flex-1">
        <p className="font-medium text-text-main">{toast.message}</p>
        {toast.detail && <p className="mt-0.5 break-words text-text-muted">{toast.detail}</p>}
      </div>
      <button type="button" onClick={() => onDismiss(toast.id)} aria-label="Dismiss notification"
              className="rounded p-0.5 text-text-dim hover:text-text-main">
        <X className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </div>
  );
}
