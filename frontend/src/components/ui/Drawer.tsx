/**
 * Drawer: a side panel (right on desktop, bottom sheet on phones) for create /
 * edit forms and detail views. Built on the native <dialog> element, so the
 * browser provides the modal behaviour: top layer, inert background, focus
 * trapping and Escape handling. No dependency needed.
 *
 *   <Drawer open={open} onClose={() => setOpen(false)} title="New client" description="…"
 *           footer={<><Button onClick={…}>Cancel</Button><Button variant="primary" form="client-form" type="submit">Save</Button></>}>
 *     <form id="client-form" …>…</form>
 *   </Drawer>
 *
 * `onClose` is the single exit: Escape, the backdrop, the close button and
 * the caller's own Cancel button all go through it, so a form can refuse to
 * close while saving (`closeDisabled`).
 */
import { X } from "lucide-react";
import { useEffect, useId, useRef, type MouseEvent, type ReactNode } from "react";
import { Button } from "./Button";

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: ReactNode;
  footer?: ReactNode;
  /** Panel width on desktop. */
  size?: "md" | "lg";
  /** Ignore Escape/backdrop (e.g. while a request is in flight). */
  closeDisabled?: boolean;
}

export function Drawer({ open, onClose, title, description, children, footer, size = "md", closeDisabled = false }: DrawerProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const descriptionId = useId();

  // Keep the native dialog in step with `open`.
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    else if (!open && dialog.open) dialog.close();
  }, [open]);

  // Escape fires "cancel"; route it through onClose so the caller decides.
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const onCancel = (event: Event) => {
      event.preventDefault();
      if (!closeDisabled) onClose();
    };
    dialog.addEventListener("cancel", onCancel);
    return () => dialog.removeEventListener("cancel", onCancel);
  }, [onClose, closeDisabled]);

  // Clicks on the backdrop land on the <dialog> element itself, not the panel.
  const onBackdropClick = (event: MouseEvent<HTMLDialogElement>) => {
    if (event.target === event.currentTarget && !closeDisabled) onClose();
  };

  const width = size === "lg" ? "sm:max-w-2xl" : "sm:max-w-lg";
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      onClick={onBackdropClick}
      className="m-0 h-full max-h-none w-full max-w-none bg-transparent p-0 backdrop:bg-black/60 backdrop:backdrop-blur-[1px] open:flex"
    >
      <div className={`ml-auto mt-auto flex max-h-[92vh] w-full flex-col rounded-t-2xl border border-border bg-surface-card shadow-card sm:mt-0 sm:h-full sm:max-h-none sm:rounded-none sm:border-y-0 sm:border-r-0 ${width}`}>
        <header className="flex items-start justify-between gap-4 border-b border-border px-5 py-4">
          <div className="min-w-0">
            <h2 id={titleId} className="truncate text-sm font-semibold text-text-main">{title}</h2>
            {description && <p id={descriptionId} className="mt-0.5 text-xs text-text-muted">{description}</p>}
          </div>
          <Button size="sm" variant="ghost" onClick={onClose} disabled={closeDisabled} aria-label="Close panel"
                  icon={<X className="h-4 w-4" aria-hidden="true" />} />
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer && <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3">{footer}</footer>}
      </div>
    </dialog>
  );
}
