/**
 * AutoInspect by SecureRoot logo (2026-12-12). Files in public/brand are resized copies of the supplied
 * logo pack; nothing is redrawn. `tone` picks the artwork for the surface behind it.
 */
const FILES = {
  light: "/brand/autoinspect-on-light.png",   // navy artwork, for white and light surfaces
  navy: "/brand/autoinspect-on-navy.png",     // blue, cyan and white artwork, for navy surfaces
  icon: "/brand/autoinspect-icon.png",        // square mark on its own navy tile
} as const;

export function BrandLogo({ tone, className = "h-9" }: { tone: "light" | "navy"; className?: string }) {
  return <img src={FILES[tone]} alt="AutoInspect by SecureRoot" width={498} height={160} className={`w-auto shrink-0 ${className}`} />;
}

export function BrandIcon({ className = "h-9 w-9" }: { className?: string }) {
  return <img src={FILES.icon} alt="AutoInspect by SecureRoot" width={256} height={256} className={`shrink-0 rounded-lg ${className}`} />;
}
