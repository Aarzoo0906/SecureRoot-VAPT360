/**
 * "Read-only access" indicator for viewers (2026-11-25). Shown in the top
 * bar on every tenant page, so a viewer always knows why there are no
 * create, edit, scan or triage controls. The explanation is in the title
 * (hover) and in the accessible description; the text label is hidden only
 * on the narrowest screens, where the icon keeps an accessible name.
 */
import { Eye } from "lucide-react";
import { useId } from "react";
import { READ_ONLY_HINT, READ_ONLY_TITLE } from "../../utils/permissions";

export function ReadOnlyBadge({ className = "" }: { className?: string }) {
  const hintId = useId();
  return (
    <span role="status" aria-label={READ_ONLY_TITLE} aria-describedby={hintId} title={READ_ONLY_HINT}
          className={`inline-flex shrink-0 items-center gap-1.5 rounded-full bg-info/15 px-2.5 py-1 text-[11px] font-medium text-text-muted ring-1 ring-inset ring-info/40 ${className}`}>
      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
      <span className="hidden md:inline">{READ_ONLY_TITLE}</span>
      <span id={hintId} className="sr-only">{READ_ONLY_HINT}</span>
    </span>
  );
}
