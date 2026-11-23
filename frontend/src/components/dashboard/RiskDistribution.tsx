/**
 * Active findings by severity (summary.findings_active_by_severity): an SVG
 * donut plus labelled bars. Hand-drawn (five segments do not need a chart
 * library), so it is in the main bundle without growing it noticeably.
 */
import { severityHex, severityName, severityTone } from "../../utils/severity";
import type { SeveritySlice } from "../../utils/dashboardData";

function Donut({ slices, total }: { slices: SeveritySlice[]; total: number }) {
  const r = 42, c = 2 * Math.PI * r;
  const segments: { severity: SeveritySlice["severity"]; len: number; start: number }[] = [];
  for (const s of slices) {
    if (total <= 0 || s.count <= 0) continue;
    const prev = segments[segments.length - 1];
    segments.push({ severity: s.severity, len: (s.count / total) * c, start: prev ? prev.start + prev.len : 0 });
  }
  return (
    <svg viewBox="0 0 100 100" className="h-36 w-36 shrink-0 -rotate-90" aria-hidden="true">
      <circle cx="50" cy="50" r={r} fill="none" strokeWidth="12" className="stroke-surface-raised" />
      {segments.map((seg) => (
        <circle key={seg.severity} cx="50" cy="50" r={r} fill="none" strokeWidth="12" stroke={severityHex[seg.severity]}
                strokeDasharray={`${seg.len} ${c - seg.len}`} strokeDashoffset={-seg.start} />
      ))}
    </svg>
  );
}

/** `onOpen(severity)` opens the vulnerability list filtered to that severity. */
export function RiskDistribution({ slices, onOpen }: { slices: SeveritySlice[]; onOpen: (severity: SeveritySlice["severity"]) => void }) {
  const total = slices.reduce((sum, s) => sum + s.count, 0);
  const max = Math.max(1, ...slices.map((s) => s.count));
  return (
    <div className="flex flex-col items-center gap-5 px-5 py-5 sm:flex-row sm:items-center">
      <div className="relative">
        <Donut slices={slices} total={total} />
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold tabular-nums text-text-main">{total.toLocaleString("en-US")}</span>
          <span className="text-[11px] text-text-dim">active</span>
        </div>
      </div>
      <ul className="w-full min-w-0 flex-1 space-y-2.5">
        {slices.map((s) => (
          <li key={s.severity}>
            <button type="button" onClick={() => onOpen(s.severity)}
                    aria-label={`${s.count} active ${s.severity} findings (${s.percent}%). Open ${s.severity} vulnerabilities.`}
                    className="block w-full rounded-md px-1 py-0.5 text-left text-xs hover:bg-surface-raised/60">
              <span className="mb-1 flex items-center justify-between gap-2">
                <span className={`flex items-center gap-2 font-medium ${severityTone[s.severity].text}`}>
                  <span className={`h-2 w-2 rounded-sm ${severityTone[s.severity].bar}`} aria-hidden="true" />
                  {severityName[s.severity]}
                </span>
                <span className="tabular-nums text-text-muted">
                  {s.count.toLocaleString("en-US")} <span className="text-text-dim">({s.percent}%)</span>
                </span>
              </span>
              <span className="block h-1.5 w-full rounded-full bg-surface-raised">
                <span className={`block h-1.5 rounded-full transition-[width] duration-700 ${severityTone[s.severity].bar}`}
                      style={{ width: `${(s.count / max) * 100}%` }} />
              </span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
