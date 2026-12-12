/**
 * Small building blocks shared by the organisation and platform pages
 * (2026-11-23). Composed from the existing tokens; no new design language.
 */
import { Check, Copy, Lock } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { EmptyState } from "../ui/States";

export type PillTone = "success" | "warning" | "danger" | "info" | "primary";

const toneClass: Record<PillTone, string> = {
  success: "bg-success/15 text-success-fg ring-success/40",
  warning: "bg-warning/15 text-warning-fg ring-warning/40",
  danger: "bg-critical/15 text-critical-fg ring-critical/40",
  info: "bg-info/15 text-text-muted ring-info/40",
  primary: "bg-primary/15 text-primary-fg ring-primary/40",
};

/** Text status pill (the text carries the meaning, colour only supports it). */
export function Pill({ tone, children }: { tone: PillTone; children: ReactNode }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${toneClass[tone]}`}>
      {children}
    </span>
  );
}

export function PageHeader({ title, description, action }: { title: string; description?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-text-main">{title}</h2>
        {description && <p className="mt-1 text-sm text-text-muted">{description}</p>}
      </div>
      {action}
    </div>
  );
}

/** Honest state for a page the signed-in role may not open (the backend refuses it too). */
export function NotAvailableForRole({ roleName }: { roleName: string }) {
  return (
    <Card className="mx-auto max-w-xl">
      <EmptyState icon={<Lock className="h-6 w-6" aria-hidden="true" />} title="Not available for your role">
        This page is not available to the {roleName} role. If you need access, ask your Organisation Admin.
      </EmptyState>
    </Card>
  );
}

/**
 * A development-only link (password reset or invitation) returned by the
 * backend when no mail server is configured. Shown as text with a copy
 * button; the caller decides when to drop it from memory.
 */
export function DevLinkBox({ title, url, note }: { title: string; url: string; note: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div role="note" className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs">
      <p className="font-semibold uppercase tracking-wide text-warning-fg">{title}</p>
      <p className="mt-1 text-warning-fg/90">{note}</p>
      <div className="mt-2 flex items-start gap-2">
        <code className="min-w-0 flex-1 break-all rounded border border-border bg-surface-base px-2 py-1 font-mono text-[11px] text-text-main">{url}</code>
        <Button size="sm" variant="secondary" onClick={copy} aria-label="Copy link"
                icon={copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}>
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>
    </div>
  );
}

/** Label/value rows for detail panels. */
export function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-border py-2 text-xs last:border-b-0">
      <dt className="text-text-dim">{label}</dt>
      <dd className="min-w-0 break-words text-right text-text-main">{children}</dd>
    </div>
  );
}

/** A KPI tile showing a server figure; `value` is null when it could not be loaded (shown as "—", never 0). */
export function KpiTile({ label, value, hint }: { label: string; value: number | string | null; hint?: string }) {
  return (
    <Card className="p-4">
      <p className="text-[11px] font-medium uppercase tracking-wide text-text-dim">{label}</p>
      <p className="mt-1 text-2xl font-semibold tabular-nums text-text-main">{value ?? "—"}</p>
      {hint && <p className="mt-1 text-[11px] text-text-muted">{hint}</p>}
    </Card>
  );
}
