/**
 * Hero illustration: a central VAPT360 core with scanning rings, connected
 * asset nodes and travelling packets, drawn in SVG and animated with CSS
 * (transform/opacity/stroke-dashoffset only — no JS per frame). Marked
 * decorative; the headline carries the meaning.
 */
import { Bug, Globe, Network, Server, Smartphone } from "lucide-react";
import { useTilt } from "../../hooks/useScrollEffects";

const NODES = [
  { x: 86, y: 92, Icon: Globe, label: "Web app", tone: "text-sky-300" },
  { x: 414, y: 84, Icon: Server, label: "API", tone: "text-cyan-300" },
  { x: 60, y: 300, Icon: Network, label: "Network", tone: "text-emerald-300" },
  { x: 440, y: 316, Icon: Smartphone, label: "Mobile", tone: "text-violet-300" },
];
const CENTER = { x: 250, y: 200 };

export function HeroVisual() {
  const tilt = useTilt(5);
  return (
    <div className="perspective-1200 relative mx-auto w-full max-w-[520px]" aria-hidden="true">
      <div {...tilt} className={`${tilt.className} preserve-3d relative aspect-[5/4]`}>
        {/* Radial lighting */}
        <div className="absolute inset-0 rounded-full bg-[radial-gradient(circle_at_50%_50%,rgb(59_130_246/0.28),transparent_60%)] blur-2xl" />

        <svg viewBox="0 0 500 400" className="absolute inset-0 h-full w-full overflow-visible">
          <defs>
            <linearGradient id="link" x1="0" x2="1">
              <stop offset="0" stopColor="#06b6d4" stopOpacity="0.1" />
              <stop offset="1" stopColor="#3b82f6" stopOpacity="0.9" />
            </linearGradient>
            <radialGradient id="core">
              <stop offset="0" stopColor="#1d4ed8" />
              <stop offset="0.7" stopColor="#0b1120" />
              <stop offset="1" stopColor="#0b1120" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Orbit rings */}
          <g style={{ transformOrigin: "250px 200px" }} className="animate-spin-slow">
            <ellipse cx="250" cy="200" rx="190" ry="120" fill="none" stroke="#273449" strokeWidth="1" strokeDasharray="4 10" />
          </g>
          <g style={{ transformOrigin: "250px 200px" }} className="animate-spin-slower">
            <ellipse cx="250" cy="200" rx="140" ry="92" fill="none" stroke="#273449" strokeWidth="1" />
            <circle cx="390" cy="200" r="3" fill="#06b6d4" />
          </g>

          {/* Links from assets to the core, with travelling packets */}
          {NODES.map((n, i) => (
            <g key={n.label}>
              <line x1={n.x} y1={n.y} x2={CENTER.x} y2={CENTER.y} stroke="#1e293b" strokeWidth="1.5" />
              <line x1={n.x} y1={n.y} x2={CENTER.x} y2={CENTER.y} stroke="url(#link)" strokeWidth="1.5"
                    strokeDasharray="6 18" className="animate-dash" style={{ animationDelay: `${i * 0.6}s` }} />
            </g>
          ))}

          {/* Scanning rings */}
          {[0, 1.2, 2.4].map((delay) => (
            <circle key={delay} cx="250" cy="200" r="48" fill="none" stroke="#3b82f6" strokeWidth="1.5"
                    className="animate-ring" style={{ transformOrigin: "250px 200px", animationDelay: `${delay}s` }} />
          ))}

          {/* Core */}
          <circle cx="250" cy="200" r="70" fill="url(#core)" opacity="0.9" />
          <circle cx="250" cy="200" r="46" fill="#0f172a" stroke="#3b82f6" strokeWidth="1.5" />
          <circle cx="250" cy="200" r="46" fill="none" stroke="#06b6d4" strokeWidth="1" strokeDasharray="40 220" className="animate-dash" />
          <path d="M250 172 l22 9 v18 c0 14 -10 24 -22 29 c-12 -5 -22 -15 -22 -29 v-18z" fill="#3b82f6" fillOpacity="0.18" stroke="#60a5fa" strokeWidth="1.5" />
          <path d="M240 200 l7 7 l14 -16" fill="none" stroke="#a5f3fc" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>

        {/* Asset nodes (HTML for crisp icons and text) */}
        {NODES.map((n, i) => (
          <div key={n.label}
               className={`absolute flex -translate-x-1/2 -translate-y-1/2 items-center gap-2 rounded-lg border border-border bg-surface-card/90 px-2.5 py-1.5 text-[11px] text-text-muted shadow-card backdrop-blur ${i % 2 ? "animate-float-slow" : "animate-float"}`}
               style={{ left: `${(n.x / 500) * 100}%`, top: `${(n.y / 400) * 100}%`, animationDelay: `${i * 0.9}s` }}>
            <n.Icon className={`h-3.5 w-3.5 ${n.tone}`} />
            {n.label}
          </div>
        ))}

        {/* Floating finding indicators */}
        <div className="animate-float absolute left-[58%] top-[22%] hidden items-center sm:flex gap-1.5 rounded-md border border-critical/40 bg-critical/10 px-2 py-1 text-[10px] font-medium text-red-300" style={{ animationDelay: "1.5s" }}>
          <Bug className="h-3 w-3" /> Critical · 1
        </div>
        <div className="animate-float-slow absolute left-[22%] top-[70%] hidden items-center sm:flex gap-1.5 rounded-md border border-warning/40 bg-warning/10 px-2 py-1 text-[10px] font-medium text-amber-200" style={{ animationDelay: "0.4s" }}>
          Medium · 3
        </div>
        <div className="animate-float absolute left-[66%] top-[74%] hidden rounded-md sm:block border border-success/40 bg-success/10 px-2 py-1 text-[10px] font-medium text-emerald-200" style={{ animationDelay: "2.2s" }}>
          Scope approved
        </div>
        <p className="absolute bottom-0 right-0 text-[10px] text-text-dim">Illustration</p>
      </div>
    </div>
  );
}
