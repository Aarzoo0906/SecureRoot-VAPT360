/**
 * Eight KPI cards from GET /dashboard/summary. Each card is one link-like
 * button (stretched over the card) to the page behind the figure; the
 * security score card adds a formula tooltip. Values count up from 0
 * unless the user prefers reduced motion. Viewers see "not available for
 * your role" instead of a zero for operational figures.
 */
import {
  Activity, Boxes, CheckCircle2, Gauge, Lock, Radar, ShieldAlert, Siren, TriangleAlert, type LucideIcon,
} from "lucide-react";
import { useCountUp } from "../../hooks/useMotion";
import type { PageKey } from "../../types";
import { scoreTone, securityScoreTooltip, type Kpi, type KpiId, type KpiTone } from "../../utils/dashboardData";
import { InfoTooltip } from "../ui/InfoTooltip";
import { Skeleton, SkeletonBlock } from "../ui/Skeleton";

const icons: Record<KpiId, LucideIcon> = {
  score: Gauge, assets: Boxes, scans: Radar, running: Activity, critical: Siren, high: TriangleAlert, open: ShieldAlert, resolved: CheckCircle2,
};

const toneClasses: Record<Exclude<KpiTone, "score">, string> = {
  primary: "bg-primary/15 text-primary ring-primary/30",
  secondary: "bg-secondary/15 text-secondary-fg ring-secondary/30",
  warning: "bg-warning/15 text-warning-fg ring-warning/30",
  critical: "bg-critical/15 text-critical-fg ring-critical/30",
  high: "bg-high/15 text-high-fg ring-high/30",
  success: "bg-success/15 text-success-fg ring-success/30",
};

const scoreToneClasses = {
  good: { chip: "bg-success/15 text-success-fg ring-success/30", stroke: "stroke-success" },
  fair: { chip: "bg-low/15 text-low-fg ring-low/30", stroke: "stroke-low" },
  poor: { chip: "bg-high/15 text-high-fg ring-high/30", stroke: "stroke-high" },
  bad: { chip: "bg-critical/15 text-critical-fg ring-critical/30", stroke: "stroke-critical" },
};

function ScoreRing({ score }: { score: number }) {
  const r = 16, c = 2 * Math.PI * r;
  const tone = scoreToneClasses[scoreTone(score)];
  return (
    <svg viewBox="0 0 40 40" className="h-10 w-10 -rotate-90" aria-hidden="true">
      <circle cx="20" cy="20" r={r} fill="none" strokeWidth="4" className="stroke-surface-raised" />
      <circle cx="20" cy="20" r={r} fill="none" strokeWidth="4" strokeLinecap="round" className={`${tone.stroke} transition-[stroke-dashoffset] duration-700`}
              strokeDasharray={c} strokeDashoffset={c * (1 - Math.max(0, Math.min(100, score)) / 100)} />
    </svg>
  );
}

function KpiCard({ kpi, onOpen }: { kpi: Kpi; onOpen: (page: PageKey) => void }) {
  const animated = useCountUp(kpi.value);
  const Icon = kpi.restricted ? Lock : icons[kpi.id];
  const chip = kpi.tone === "score"
    ? (kpi.value === null ? toneClasses.primary : scoreToneClasses[scoreTone(kpi.value)].chip)
    : toneClasses[kpi.tone];
  const shown = animated === null ? "—" : animated.toLocaleString("en-US", { maximumFractionDigits: 1 });
  return (
    <div className="kpi-card group relative flex min-w-0 flex-col rounded-card border border-border bg-surface-card p-4 shadow-card hover:border-border-strong hover:bg-surface-raised/40 sm:p-5">
      {/* Stretched button: the whole card navigates; the tooltip button sits above it. */}
      <button type="button" onClick={() => onOpen(kpi.page)} aria-label={kpi.ariaLabel}
              className="absolute inset-0 z-0 rounded-card focus-visible:outline-offset-[-2px]" />
      <div className="pointer-events-none relative flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="flex items-center gap-1 text-[11px] font-medium uppercase tracking-wide text-text-muted">
            {kpi.label}
            {kpi.id === "score" && (
              <InfoTooltip label="How the security score is calculated" text={securityScoreTooltip()} align="left"
                           className="pointer-events-auto z-10" />
            )}
          </p>
          <p className="mt-2 text-2xl font-semibold tabular-nums text-text-main sm:text-3xl" aria-hidden="true">
            {shown}
            {kpi.id === "score" && kpi.value !== null && <span className="ml-1 text-sm font-normal text-text-dim">/ 100</span>}
          </p>
        </div>
        {kpi.id === "score" && kpi.value !== null ? <ScoreRing score={kpi.value} /> : (
          <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ring-1 ring-inset ${chip}`}>
            <Icon className="h-5 w-5" aria-hidden="true" />
          </span>
        )}
      </div>
      <div className="pointer-events-none relative mt-3 flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-xs" aria-hidden="true">
        <span className={`min-w-0 truncate ${kpi.restricted ? "text-text-dim italic" : "text-text-muted"}`}>{kpi.note}</span>
        {kpi.weekly && <span className="shrink-0 rounded-md bg-surface-raised px-1.5 py-0.5 text-[11px] text-text-main">{kpi.weekly}</span>}
      </div>
    </div>
  );
}

export function KpiCards({ kpis, onOpen }: { kpis: Kpi[]; onOpen: (page: PageKey) => void }) {
  return (
    <div className="grid grid-cols-1 gap-3 min-[420px]:grid-cols-2 xl:grid-cols-4">
      {kpis.map((kpi) => <KpiCard key={kpi.id} kpi={kpi} onOpen={onOpen} />)}
    </div>
  );
}

export function KpiSkeleton() {
  return (
    <SkeletonBlock label="Loading key figures" className="grid grid-cols-1 gap-3 min-[420px]:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: 8 }, (_, i) => (
        <div key={i} className="rounded-card border border-border bg-surface-card p-5">
          <Skeleton className="h-3 w-24" />
          <Skeleton className="mt-3 h-7 w-16" />
          <Skeleton className="mt-4 h-3 w-32" />
        </div>
      ))}
    </SkeletonBlock>
  );
}
