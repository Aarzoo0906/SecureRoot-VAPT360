/**
 * Small "i" button with a tooltip that opens on hover and keyboard focus,
 * stays while hovered, and closes with Escape (WCAG 1.4.13). The text is
 * also the button's accessible description, so screen readers get it
 * without opening anything.
 */
import { Info } from "lucide-react";
import { useId, useState } from "react";

interface InfoTooltipProps {
  /** Accessible name of the button, e.g. "About the security score". */
  label: string;
  text: string;
  className?: string;
  align?: "left" | "right";
}

export function InfoTooltip({ label, text, className = "", align = "right" }: InfoTooltipProps) {
  const id = useId();
  const [open, setOpen] = useState(false);
  return (
    <span className={`relative inline-flex ${className}`}
          onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button type="button" aria-label={label} aria-describedby={id}
              onFocus={() => setOpen(true)} onBlur={() => setOpen(false)}
              onClick={() => setOpen((v) => !v)}
              onKeyDown={(e) => { if (e.key === "Escape" && open) { e.stopPropagation(); setOpen(false); } }}
              className="rounded-full p-0.5 text-text-dim hover:text-text-main">
        <Info className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      <span id={id} role="tooltip"
            className={`absolute top-full z-30 mt-1.5 w-64 max-w-[calc(100vw-2rem)] rounded-lg border border-border-strong bg-surface-raised px-3 py-2 text-left text-[11px] font-normal normal-case leading-relaxed tracking-normal text-text-main shadow-card ${align === "right" ? "right-0" : "left-0"} ${open ? "popover-enter" : "sr-only"}`}>
        {text}
      </span>
    </span>
  );
}
