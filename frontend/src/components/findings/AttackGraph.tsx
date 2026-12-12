/**
 * Attack-path map renderer (2026-12-12): draws utils/attackGraph.ts as a subway-style SVG in the theme colours.
 * Line style says how much is known (see the legend); nothing here adds data. All text is rendered as SVG/React
 * text nodes, so finding titles cannot inject markup.
 */
import { edgePath, wrapLabel, type AttackGraph, type EdgeKind, type GraphNode } from "../../utils/attackGraph";

const LINE = "var(--color-primary)";
const INK = "var(--color-navy)";
const PAPER = "var(--color-surface-card)";
const OBJECTIVE = "var(--color-brand-cyan)";

const EDGE_STYLE: Record<EdgeKind, { opacity: number; dash?: string }> = {
  confirmed: { opacity: 1 },
  detected: { opacity: 1, dash: "11 8" },
  theoretical: { opacity: 0.28 },
  blocked: { opacity: 0.28 },
};

const EDGE_LABEL: Record<EdgeKind, string> = {
  confirmed: "Confirmed by an analyst",
  detected: "Detected by a scanner, not confirmed",
  theoretical: "Theoretical (a field is not recorded)",
  blocked: "Blocked (finding resolved)",
};

function Cross({ x, y }: { x: number; y: number }) {
  return (
    <g stroke={INK} strokeWidth={2.5} strokeLinecap="round">
      <line x1={x - 5} y1={y - 5} x2={x + 5} y2={y + 5} />
      <line x1={x - 5} y1={y + 5} x2={x + 5} y2={y - 5} />
    </g>
  );
}

function NodeMark({ node }: { node: GraphNode }) {
  if (node.kind === "weakness") return <circle cx={node.x} cy={node.y} r={5.5} fill={INK} stroke={PAPER} strokeWidth={1.5} />;
  const fill = node.kind === "objective" && node.known ? OBJECTIVE : PAPER;
  return <circle cx={node.x} cy={node.y} r={8.5} fill={fill} stroke={INK} strokeWidth={2.5} strokeDasharray={node.known ? undefined : "3 3"} />;
}

function NodeLabel({ node }: { node: GraphNode }) {
  const lines = wrapLabel(node.label, 24, 2);
  const halo = { stroke: PAPER, strokeWidth: 4, paintOrder: "stroke" as const, strokeLinejoin: "round" as const };
  return (
    <g textAnchor="middle" fontFamily="inherit">
      {lines.map((line, i) => (
        <text key={i} x={node.x} y={node.y - 15 - (lines.length - 1 - i) * 13} fontSize={12} fontWeight={600}
              fontStyle={node.known ? undefined : "italic"} fill="var(--color-text-main)" {...halo}>{line}</text>
      ))}
      {node.sub && (
        <text x={node.x} y={node.y + 23} fontSize={10.5} fill="var(--color-text-muted)" {...halo}>{wrapLabel(node.sub, 34, 1)[0]}</text>
      )}
    </g>
  );
}

export function AttackGraphSvg({ graph, label }: { graph: AttackGraph; label: string }) {
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  // Faint lines first, so solid lines stay on top where they share a segment.
  const edges = [...graph.edges].sort((a, b) => EDGE_STYLE[a.kind].opacity - EDGE_STYLE[b.kind].opacity);
  return (
    <div className="overflow-x-auto">
      <svg viewBox={`0 0 ${graph.width} ${graph.height}`} role="img" aria-label={label}
           className="h-auto w-full min-w-[760px]" style={{ maxHeight: Math.max(graph.height, 200) }}>
        <g fill="none" stroke={LINE} strokeWidth={4.5} strokeLinecap="round">
          {edges.map((edge) => {
            const from = byId.get(edge.from);
            const to = byId.get(edge.to);
            if (!from || !to) return null;
            const style = EDGE_STYLE[edge.kind];
            return <path key={edge.id} d={edgePath(from, to)} opacity={style.opacity} strokeDasharray={style.dash} />;
          })}
        </g>
        {edges.filter((e) => e.kind === "blocked").map((edge) => {
          const from = byId.get(edge.from);
          const to = byId.get(edge.to);
          return from && to ? <Cross key={edge.id} x={(from.x + to.x) / 2} y={(from.y + to.y) / 2} /> : null;
        })}
        {graph.nodes.map((node) => (
          <g key={node.id}>
            <title>{node.sub ? `${node.label} (${node.sub})` : node.label}</title>
            <NodeMark node={node} />
            <NodeLabel node={node} />
          </g>
        ))}
      </svg>
    </div>
  );
}

function LegendLine({ kind }: { kind: EdgeKind }) {
  const style = EDGE_STYLE[kind];
  return (
    <svg width="44" height="12" viewBox="0 0 44 12" aria-hidden="true" className="shrink-0">
      <line x1="3" y1="6" x2="41" y2="6" stroke={LINE} strokeWidth={4} strokeLinecap="round" opacity={style.opacity} strokeDasharray={style.dash ? "8 6" : undefined} />
      {kind === "blocked" && <g transform="scale(0.8) translate(5.5 1.5)"><Cross x={22} y={6} /></g>}
    </svg>
  );
}

function LegendDot({ kind }: { kind: "weakness" | "state" | "objective" | "unknown" }) {
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" className="shrink-0">
      {kind === "weakness"
        ? <circle cx="9" cy="9" r="4.5" fill={INK} />
        : <circle cx="9" cy="9" r="6" fill={kind === "objective" ? OBJECTIVE : PAPER} stroke={INK} strokeWidth={2} strokeDasharray={kind === "unknown" ? "3 3" : undefined} />}
    </svg>
  );
}

export function AttackGraphLegend() {
  const item = "flex items-center gap-1.5";
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1.5 text-[11px] text-text-muted" aria-label="Legend">
      {(["confirmed", "detected", "theoretical", "blocked"] as const).map((kind) => (
        <li key={kind} className={item}><LegendLine kind={kind} />{EDGE_LABEL[kind]}</li>
      ))}
      <li className={item}><LegendDot kind="weakness" />Weakness (one finding)</li>
      <li className={item}><LegendDot kind="state" />Attacker position or affected asset</li>
      <li className={item}><LegendDot kind="objective" />Objective at risk (from CVSS impact)</li>
      <li className={item}><LegendDot kind="unknown" />Not recorded</li>
    </ul>
  );
}
