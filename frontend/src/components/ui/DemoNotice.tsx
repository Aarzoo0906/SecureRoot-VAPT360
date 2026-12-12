import { FlaskConical } from "lucide-react";
import { DEMO_DATA_NOTICE } from "../../data/demoData";

/** Visible marker so synthetic data is never mistaken for scanner output. */
export function DemoNotice({ compact = false }: { compact?: boolean }) {
  if (compact) {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-md bg-warning/10 px-2 py-0.5 text-[11px] font-medium text-warning-fg ring-1 ring-inset ring-warning/30"
        title={DEMO_DATA_NOTICE}
      >
        <FlaskConical className="h-3 w-3" aria-hidden="true" />
        Demo data
      </span>
    );
  }
  return (
    <div
      role="note"
      className="flex items-center gap-2 rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-xs text-warning-fg"
    >
      <FlaskConical className="h-4 w-4 shrink-0" aria-hidden="true" />
      {DEMO_DATA_NOTICE}
    </div>
  );
}
