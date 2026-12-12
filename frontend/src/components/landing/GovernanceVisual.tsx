/**
 * Illustration for the landing page's "Security & governance" section: the
 * platform's controls drawn as four stacked layers a scan has to pass through,
 * in an isometric view. Purely decorative (every control is listed as text
 * beside it), so the whole figure is hidden from assistive technology.
 *
 * The grouping into layers is a presentation choice; the counts are the
 * number of listed controls that belong to each layer. Colours come from the
 * theme variables; motion uses the existing animation utilities, which switch
 * off under reduced motion.
 */
import { Container, KeyRound, ScrollText, Stamp, type LucideIcon } from "lucide-react";

interface Layer { title: string; note: string; Icon: LucideIcon; color: string }

/** Top to bottom: the order a scan meets them. */
const LAYERS: Layer[] = [
  { title: "Identity", note: "Sign-in and roles", Icon: KeyRound, color: "var(--color-primary)" },
  { title: "Authorisation", note: "Approval and scope", Icon: Stamp, color: "var(--color-secondary)" },
  { title: "Execution", note: "Contained scanners", Icon: Container, color: "var(--color-primary-strong)" },
  { title: "Evidence", note: "Redaction and audit", Icon: ScrollText, color: "var(--color-surface-sidebar)" },
];

const W = 400, H = 412;
const CX = 150;           // plates sit left of centre; labels go on the right
const HW = 120, HH = 46;  // half width / half height of a plate's top face
const T = 13;             // plate thickness
const FIRST = 96, STEP = 78;

export function GovernanceVisual() {
  // Painter's order: lowest plate first, so each plate overlaps the one beneath it.
  const plates = LAYERS.map((layer, i) => ({ ...layer, i, cy: FIRST + i * STEP })).reverse();
  return (
    <div className="relative overflow-hidden rounded-3xl border border-border bg-surface-base p-5 sm:p-6" aria-hidden="true">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full">
        {/* The scan entering from the top */}
        <g>
          <rect x={CX - 52} y="6" width="104" height="24" rx="12" fill="var(--color-surface-card)" stroke="var(--color-border-strong)" />
          <circle cx={CX - 38} cy="18" r="4" fill="var(--color-primary)" className="animate-pulse-soft" />
          <text x={CX - 28} y="22" fontSize="11" fontWeight="600" fill="var(--color-text-main)">Scan request</text>
          <line x1={CX} y1="30" x2={CX} y2={FIRST - HH - 2} stroke="var(--color-primary)" strokeWidth="1.5" strokeDasharray="3 5"
                strokeLinecap="round" className="animate-dash" />
        </g>

        {plates.map(({ title, note, Icon, color, i, cy }) => (
          <g key={title}>
            {/* soft ground shadow under the lowest plate only */}
            {i === LAYERS.length - 1 && <ellipse cx={CX} cy={cy + HH + T + 8} rx={HW * 0.8} ry="9" fill="var(--color-text-main)" opacity="0.08" />}
            {/* sides */}
            <path d={`M${CX - HW} ${cy} L${CX} ${cy + HH} L${CX} ${cy + HH + T} L${CX - HW} ${cy + T}Z`} fill={color} opacity="0.92" />
            <path d={`M${CX} ${cy + HH} L${CX + HW} ${cy} L${CX + HW} ${cy + T} L${CX} ${cy + HH + T}Z`} fill={color} opacity="0.68" />
            {/* top face: white, tinted with the layer's colour */}
            <path d={`M${CX} ${cy - HH} L${CX + HW} ${cy} L${CX} ${cy + HH} L${CX - HW} ${cy}Z`} fill="var(--color-surface-card)" />
            <path d={`M${CX} ${cy - HH} L${CX + HW} ${cy} L${CX} ${cy + HH} L${CX - HW} ${cy}Z`} fill={color} fillOpacity="0.14"
                  stroke={color} strokeWidth="1.5" strokeLinejoin="round" />
            {/* icon badge on the plate */}
            <circle cx={CX} cy={cy} r="16" fill="var(--color-surface-card)" stroke={color} strokeWidth="1.5" />
            <Icon x={CX - 9} y={cy - 9} width={18} height={18} color={color} strokeWidth={1.9} />
            {/* leader and label */}
            <line x1={CX + HW} y1={cy + T / 2} x2={CX + HW + 16} y2={cy + T / 2} stroke={color} strokeWidth="1.5" strokeLinecap="round" />
            <circle cx={CX + HW + 16} cy={cy + T / 2} r="2.5" fill={color} />
            <text x={CX + HW + 26} y={cy + 4} fontSize="13" fontWeight="700" fill="var(--color-text-main)">{title}</text>
            <text x={CX + HW + 26} y={cy + 19} fontSize="10.5" fill="var(--color-text-muted)">{note}</text>
          </g>
        ))}
      </svg>
      <p className="mt-1 flex items-center justify-between gap-3 border-t border-border pt-4 text-xs">
        <span className="font-semibold text-text-main">Four layers a scan passes before its findings are stored</span>
        <span className="shrink-0 text-text-dim">Illustration</span>
      </p>
    </div>
  );
}
