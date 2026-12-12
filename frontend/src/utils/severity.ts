/**
 * Severity colours: the single source for badges, bars, heatmap cells and
 * charts. Class names refer to the `--color-<severity>` (fill) and
 * `--color-<severity>-fg` (readable text on light surfaces) tokens in
 * index.css; `severityHex` mirrors those values for SVG charts (a test keeps
 * the two in step). Low is a lighter blue, not the accent; medium is gold, not
 * the warning amber, so severity never reads as a UI state.
 */
import type { ApiSeverity } from "../services/findings.ts";
import type { Severity } from "../types";

export const SEVERITY_ORDER: readonly ApiSeverity[] = ["critical", "high", "medium", "low", "informational"];

export const severityName: Record<ApiSeverity, Severity> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational",
};

/** Fill colours (must equal the `--color-*` tokens in index.css). */
export const severityHex: Record<ApiSeverity, string> = {
  critical: "#b3261e",
  high: "#d9622b",
  medium: "#d4a017",
  low: "#4a9bd4",
  informational: "#7c8a99",
};

/** Text colours for light surfaces (must equal the `--color-*-fg` tokens). */
export const severityFgHex: Record<ApiSeverity, string> = {
  critical: "#9b1c16",
  high: "#9a4a0c",
  medium: "#7a5c00",
  low: "#1a5c96",
  informational: "#44525f",
};

export interface SeverityTone {
  /** Badge: tinted background, readable text, ring. */
  badge: string;
  /** Solid fill (bars, dots, legends). */
  bar: string;
  /** Readable foreground text. */
  text: string;
  /** Ring/border accent. */
  ring: string;
}

/* Full class strings (not template-built) so Tailwind can see them. */
export const severityTone: Record<ApiSeverity, SeverityTone> = {
  critical: { badge: "bg-critical/15 text-critical-fg ring-critical/40", bar: "bg-critical", text: "text-critical-fg", ring: "ring-critical/40" },
  high: { badge: "bg-high/15 text-high-fg ring-high/40", bar: "bg-high", text: "text-high-fg", ring: "ring-high/40" },
  medium: { badge: "bg-medium/15 text-medium-fg ring-medium/40", bar: "bg-medium", text: "text-medium-fg", ring: "ring-medium/40" },
  low: { badge: "bg-low/15 text-low-fg ring-low/40", bar: "bg-low", text: "text-low-fg", ring: "ring-low/40" },
  informational: { badge: "bg-info/15 text-info-fg ring-info/40", bar: "bg-info", text: "text-info-fg", ring: "ring-info/40" },
};

const byName: Record<Severity, ApiSeverity> = {
  Critical: "critical", High: "high", Medium: "medium", Low: "low", Informational: "informational",
};

/** Shared badge and bar colour classes keyed by display label (existing callers). */
export const severityStyles: Record<Severity, { badge: string; bar: string }> = {
  Critical: severityTone[byName.Critical],
  High: severityTone[byName.High],
  Medium: severityTone[byName.Medium],
  Low: severityTone[byName.Low],
  Informational: severityTone[byName.Informational],
};

export const isApiSeverity = (value: string): value is ApiSeverity => (SEVERITY_ORDER as readonly string[]).includes(value);
