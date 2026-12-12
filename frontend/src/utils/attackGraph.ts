/**
 * Attack-path map (2026-12-12): a left-to-right graph of attacker position → weakness → affected asset →
 * objective, drawn in the style of a red-team attack-path diagram.
 *
 * It is built only from recorded fields: finding status, the CVSS vector, and the asset's recorded exposure.
 * The platform does not record exploit chains between findings, so no finding-to-finding link is ever drawn.
 * Line styles state how much is known:
 *   confirmed    an analyst set the finding to "confirmed"
 *   detected     a scanner reported it; not confirmed by an analyst
 *   theoretical  a link that rests on a missing field (no attack vector, or no impact recorded)
 *   blocked      the finding is resolved
 * False positives are left out. Missing data produces an "unknown" node, never a plausible default.
 * No React, no fetch (tested in attackGraph.test.ts).
 */
import type { ApiFindingStatus, ApiSeverity } from "../services/findings.ts";
import { parseCvssVector } from "./attackPath.ts";

export type EdgeKind = "confirmed" | "detected" | "theoretical" | "blocked";
export type NodeKind = "start" | "weakness" | "asset" | "objective";

export interface GraphFinding {
  id: string;
  title: string;
  severity: ApiSeverity;
  status: ApiFindingStatus;
  cvss_vector?: string | null;
  asset_id: string;
  asset: { name: string; asset_type: string };
}

export interface GraphAssetContext { exposure?: string | null; criticality?: string | null }

export interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  sub: string | null;
  /** false = the field this node stands for is not recorded. */
  known: boolean;
  x: number;
  y: number;
  severity?: ApiSeverity;
  findingId?: string;
}

export interface GraphEdge { id: string; from: string; to: string; kind: EdgeKind }

export interface AttackGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  width: number;
  height: number;
  /** Findings drawn, and findings left out because of the drawing limit. */
  drawn: number;
  omitted: number;
  /** Drawn findings per line style. */
  counts: Record<EdgeKind, number>;
}

export const COLUMN_X: Record<NodeKind, number> = { start: 110, weakness: 370, asset: 640, objective: 880 };
export const GRAPH_WIDTH = 1000;
const ROW = 66;
const PAD_TOP = 58;
const PAD_BOTTOM = 40;
const MIN_GAP = 54;
export const DEFAULT_MAX_FINDINGS = 12;

const SEVERITY_RANK: Record<ApiSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
const SEVERITY_LABEL: Record<ApiSeverity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational" };
const STATUS_LABEL: Record<ApiFindingStatus, string> = {
  open: "new", confirmed: "confirmed", in_progress: "in progress", resolved: "resolved", accepted_risk: "risk accepted", false_positive: "false positive",
};
const STRENGTH: Record<EdgeKind, number> = { confirmed: 3, detected: 2, theoretical: 1, blocked: 0 };

interface Start { id: string; label: string; sub: string | null; known: boolean; vectorKnown: boolean }

const BY_EXPOSURE: Record<string, { id: string; label: string; sub: string | null }> = {
  internet_facing: { id: "start:internet", label: "External attacker", sub: "Internet" },
  internal: { id: "start:internal", label: "Attacker on the internal network", sub: null },
  isolated: { id: "start:isolated", label: "Attacker inside the isolated segment", sub: null },
};

/** Where the attacker starts, from the CVSS attack vector and the asset's recorded exposure. */
export function startFor(vector: string | null | undefined, asset: GraphAssetContext | null | undefined): Start {
  const av = parseCvssVector(vector)?.AV;
  const exposed = BY_EXPOSURE[asset?.exposure ?? ""];
  if (av === "N") {
    if (exposed) return { ...exposed, known: true, vectorKnown: true };
    return { id: "start:network", label: "Network attacker", sub: "asset exposure not recorded", known: true, vectorKnown: true };
  }
  if (av === "A") return { id: "start:adjacent", label: "Attacker on an adjacent network", sub: null, known: true, vectorKnown: true };
  if (av === "L") return { id: "start:local", label: "Local user on the asset", sub: null, known: true, vectorKnown: true };
  if (av === "P") return { id: "start:physical", label: "Physical access to the asset", sub: null, known: true, vectorKnown: true };
  // No usable attack vector: the asset's exposure says where it can be reached from, not how the weakness is reached.
  if (exposed) return { ...exposed, known: true, vectorKnown: false };
  return { id: "start:unknown", label: "Entry point not recorded", sub: "no attack vector or exposure", known: false, vectorKnown: false };
}

export const OBJECTIVES = [
  { id: "objective:confidentiality", label: "Data exposure", sub: "confidentiality", metric: ["C", "VC"] },
  { id: "objective:integrity", label: "Data or system tampering", sub: "integrity", metric: ["I", "VI"] },
  { id: "objective:availability", label: "Service disruption", sub: "availability", metric: ["A", "VA"] },
] as const;
const UNKNOWN_OBJECTIVE = { id: "objective:unknown", label: "Impact not recorded", sub: "no CVSS vector" };

/** Objective node ids a vector supports; null when no impact metric is recorded (unknown, not "no impact"). */
export function objectivesFor(vector: string | null | undefined): string[] | null {
  const metrics = parseCvssVector(vector);
  if (!metrics) return null;
  const values = OBJECTIVES.map((o) => metrics[o.metric[0]] ?? metrics[o.metric[1]]);
  if (values.every((v) => v === undefined)) return null;
  return OBJECTIVES.filter((_, i) => values[i] !== undefined && values[i] !== "N").map((o) => o.id);
}

export function statusKind(status: ApiFindingStatus): EdgeKind {
  if (status === "resolved") return "blocked";
  return status === "confirmed" ? "confirmed" : "detected";
}

/** Break a label into at most `lines` lines of about `width` characters; overflow ends with an ellipsis. */
export function wrapLabel(text: string, width = 24, lines = 2): string[] {
  const words = text.trim().split(/\s+/).filter(Boolean);
  const out: string[] = [];
  let current = "";
  for (const word of words) {
    const next = current ? `${current} ${word}` : word;
    if (next.length <= width || !current) current = next;
    else { out.push(current); current = word; }
  }
  if (current) out.push(current);
  const clipped = out.slice(0, lines).map((line) => (line.length > width ? `${line.slice(0, width - 1)}…` : line));
  if (out.length > lines) clipped[lines - 1] = `${clipped[lines - 1].replace(/…$/, "").slice(0, width - 1)}…`;
  return clipped;
}

/** Keep the order, push nodes apart so none sit closer than MIN_GAP. */
function spread(nodes: GraphNode[]): void {
  const sorted = [...nodes].sort((a, b) => a.y - b.y);
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i].y - sorted[i - 1].y < MIN_GAP) sorted[i].y = sorted[i - 1].y + MIN_GAP;
  }
}

const mean = (values: number[]) => values.reduce((a, b) => a + b, 0) / values.length;

export function buildAttackGraph(
  findings: GraphFinding[], assets: Record<string, GraphAssetContext | undefined>, max = DEFAULT_MAX_FINDINGS,
): AttackGraph {
  const relevant = findings.filter((f) => f.status !== "false_positive");
  const ranked = [...relevant].sort((a, b) =>
    Number(a.status === "resolved") - Number(b.status === "resolved")
    || SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.title.localeCompare(b.title) || a.id.localeCompare(b.id));
  const chosen = ranked.slice(0, max);
  // Rows: findings of the same asset stay together, assets ordered by their most severe finding.
  const firstRank = new Map<string, number>();
  chosen.forEach((f, i) => { if (!firstRank.has(f.asset_id)) firstRank.set(f.asset_id, i); });
  const rows = [...chosen].sort((a, b) => (firstRank.get(a.asset_id) ?? 0) - (firstRank.get(b.asset_id) ?? 0));

  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  const members = new Map<string, number[]>();
  const counts: Record<EdgeKind, number> = { confirmed: 0, detected: 0, theoretical: 0, blocked: 0 };
  const link = (from: string, to: string, kind: EdgeKind) => {
    const id = `${from}>${to}`;
    const existing = edges.get(id);
    if (!existing || STRENGTH[kind] > STRENGTH[existing.kind]) edges.set(id, { id, from, to, kind });
  };
  const join = (id: string, y: number) => { members.set(id, [...(members.get(id) ?? []), y]); };

  rows.forEach((f, index) => {
    const y = PAD_TOP + index * ROW;
    const context = assets[f.asset_id] ?? null;
    const start = startFor(f.cvss_vector, context);
    const kind = statusKind(f.status);
    const weakness = `weakness:${f.id}`;
    const asset = `asset:${f.asset_id}`;
    nodes.set(weakness, {
      id: weakness, kind: "weakness", label: f.title, sub: `${SEVERITY_LABEL[f.severity]} · ${STATUS_LABEL[f.status]}`,
      known: true, x: COLUMN_X.weakness, y, severity: f.severity, findingId: f.id,
    });
    if (!nodes.has(start.id)) {
      nodes.set(start.id, { id: start.id, kind: "start", label: start.label, sub: start.sub, known: start.known, x: COLUMN_X.start, y: 0 });
    }
    if (!nodes.has(asset)) {
      const facts = [f.asset.asset_type.replace(/_/g, " "), context?.criticality ? `${context.criticality} criticality` : "criticality not recorded"];
      nodes.set(asset, { id: asset, kind: "asset", label: f.asset.name, sub: facts.join(" · "), known: true, x: COLUMN_X.asset, y: 0 });
    }
    join(start.id, y);
    join(asset, y);
    // How the weakness is reached is theoretical when no attack vector is recorded, whatever the finding's status.
    const reach: EdgeKind = kind === "blocked" ? "blocked" : start.vectorKnown ? kind : "theoretical";
    link(start.id, weakness, reach);
    link(weakness, asset, kind);
    counts[reach === "theoretical" ? "theoretical" : kind] += 1;

    const objectives = objectivesFor(f.cvss_vector);
    if (objectives === null) {
      if (!nodes.has(UNKNOWN_OBJECTIVE.id)) {
        nodes.set(UNKNOWN_OBJECTIVE.id, { ...UNKNOWN_OBJECTIVE, kind: "objective", known: false, x: COLUMN_X.objective, y: 0 });
      }
      link(asset, UNKNOWN_OBJECTIVE.id, kind === "blocked" ? "blocked" : "theoretical");
    } else {
      for (const id of objectives) {
        const spec = OBJECTIVES.find((o) => o.id === id)!;
        if (!nodes.has(id)) nodes.set(id, { id, kind: "objective", label: spec.label, sub: spec.sub, known: true, x: COLUMN_X.objective, y: 0 });
        link(asset, id, kind);
      }
    }
  });

  const rowsBottom = PAD_TOP + Math.max(rows.length - 1, 0) * ROW;
  const all = [...nodes.values()];
  for (const node of all) {
    if (node.kind === "start" || node.kind === "asset") node.y = mean(members.get(node.id) ?? [PAD_TOP]);
  }
  spread(all.filter((n) => n.kind === "start"));
  spread(all.filter((n) => n.kind === "asset"));
  const order = [...OBJECTIVES.map((o) => o.id as string), UNKNOWN_OBJECTIVE.id];
  const objectives = all.filter((n) => n.kind === "objective").sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  const span = Math.max(rowsBottom - PAD_TOP, (objectives.length - 1) * MIN_GAP);
  objectives.forEach((node, i) => {
    node.y = objectives.length === 1 ? PAD_TOP + (rowsBottom - PAD_TOP) / 2 : PAD_TOP + (span * i) / (objectives.length - 1);
  });
  const bottom = all.reduce((m, n) => Math.max(m, n.y), PAD_TOP);
  return {
    nodes: all, edges: [...edges.values()], width: GRAPH_WIDTH, height: Math.round(bottom + PAD_BOTTOM),
    drawn: rows.length, omitted: relevant.length - rows.length, counts,
  };
}

/** Subway-style connector: leaves and arrives horizontally, with one smooth bend between rows. */
export function edgePath(from: { x: number; y: number }, to: { x: number; y: number }): string {
  const mid = (from.x + to.x) / 2;
  return `M ${from.x} ${from.y} C ${mid} ${from.y}, ${mid} ${to.y}, ${to.x} ${to.y}`;
}
