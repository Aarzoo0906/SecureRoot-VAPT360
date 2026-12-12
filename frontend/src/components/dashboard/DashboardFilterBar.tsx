/**
 * Dashboard filters. The project follows the top-bar project selector
 * (useProject); date range, assessment category and severity are local to
 * the dashboard. Every widget's query is built from these values.
 */
import { FolderKanban, RotateCcw, X } from "lucide-react";
import type { ApiSeverity } from "../../services/findings";
import type { ActiveScanModule } from "../../services/assets";
import {
  DEFAULT_FILTERS, MODULE_OPTIONS, RANGE_PRESETS, activeFilterCount, customRangeError, isoDay,
  type DashboardFilterState, type RangePreset,
} from "../../utils/dashboardData";
import { SEVERITY_ORDER, severityName } from "../../utils/severity";
import { FilterSelect, FormField, Input } from "../ui/FormField";

interface DashboardFilterBarProps {
  value: DashboardFilterState;
  onChange: (next: DashboardFilterState) => void;
  projectName: string | null;
  projectLoading: boolean;
  /** Clear the project selection (shown only when one is selected). */
  onClearProject: (() => void) | null;
  today: Date;
}

const presetOptions: { value: RangePreset; label: string }[] = [...RANGE_PRESETS, { value: "custom", label: "Custom" }];

export function DashboardFilterBar({ value, onChange, projectName, projectLoading, onClearProject, today }: DashboardFilterBarProps) {
  const set = (patch: Partial<DashboardFilterState>) => onChange({ ...value, ...patch });
  const rangeError = value.preset === "custom" ? customRangeError(value.from, value.to, today) : null;
  const max = isoDay(today);
  const changed = activeFilterCount(value) > 0 || value.from !== "" || value.to !== "";

  return (
    <section aria-label="Dashboard filters"
             className="flex flex-col gap-3 rounded-card border border-border bg-surface-card/80 p-3 shadow-card sm:p-4 lg:flex-row lg:flex-wrap lg:items-end">
      <div className="flex min-w-0 flex-col gap-1">
        <span className="text-[11px] font-medium text-text-dim">Project</span>
        <span className="flex min-h-[30px] items-center gap-2 rounded-lg border border-border-strong bg-surface-card px-2.5 py-1 text-xs text-text-main">
          <FolderKanban className="h-3.5 w-3.5 shrink-0 text-text-dim" aria-hidden="true" />
          <span className="min-w-0 truncate">{projectLoading ? "Loading…" : projectName ?? "All projects"}</span>
          {onClearProject && (
            <button type="button" onClick={onClearProject} aria-label="Show all projects"
                    className="rounded p-0.5 text-text-dim hover:bg-surface-raised hover:text-text-main">
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </span>
      </div>

      <fieldset className="flex min-w-0 flex-col gap-1">
        <legend className="mb-1 text-[11px] font-medium text-text-dim">Date range</legend>
        <div className="flex flex-wrap gap-1 rounded-lg border border-border bg-surface-base p-0.5">
          {presetOptions.map((o) => {
            const checked = value.preset === o.value;
            return (
              <button key={o.value} type="button" aria-pressed={checked}
                      onClick={() => set(o.value === "custom" && !value.from
                        ? { preset: "custom", from: isoDay(new Date(today.getTime() - 29 * 86_400_000)), to: max }
                        : { preset: o.value })}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${checked ? "bg-primary text-white" : "text-text-muted hover:bg-surface-raised hover:text-text-main"}`}>
                {o.label}
              </button>
            );
          })}
        </div>
      </fieldset>

      {value.preset === "custom" && (
        <div className="flex flex-wrap items-start gap-2">
          <FormField label="From" error={rangeError && !value.from ? rangeError : null}>
            {(f) => <Input {...f} type="date" value={value.from} max={value.to || max} onChange={(e) => set({ from: e.target.value })} className="w-auto" />}
          </FormField>
          <FormField label="To" error={rangeError && value.from ? rangeError : null}>
            {(f) => <Input {...f} type="date" value={value.to} min={value.from || undefined} max={max} onChange={(e) => set({ to: e.target.value })} className="w-auto" />}
          </FormField>
        </div>
      )}

      <FilterSelect<ActiveScanModule> label="Assessment category" value={value.module} placeholder="All categories"
                                      options={MODULE_OPTIONS} onChange={(v) => set({ module: v })} />
      <FilterSelect<ApiSeverity> label="Severity" value={value.severity} placeholder="All severities"
                                 options={SEVERITY_ORDER.map((s) => ({ value: s, label: severityName[s] }))} onChange={(v) => set({ severity: v })} />

      {changed && (
        <button type="button" onClick={() => onChange(DEFAULT_FILTERS)}
                className="inline-flex items-center gap-1.5 self-start rounded-lg px-2.5 py-1.5 text-xs text-text-muted hover:bg-surface-raised hover:text-text-main lg:self-end">
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Reset filters
        </button>
      )}
    </section>
  );
}
