import { useEffect, useState, useSyncExternalStore } from "react";
import { countUpValue } from "../utils/dashboardData";

const QUERY = "(prefers-reduced-motion: reduce)";

const subscribe = (onChange: () => void) => {
  if (typeof window === "undefined" || !window.matchMedia) return () => {};
  const mql = window.matchMedia(QUERY);
  mql.addEventListener("change", onChange);
  return () => mql.removeEventListener("change", onChange);
};
const snapshot = () => (typeof window !== "undefined" && window.matchMedia ? window.matchMedia(QUERY).matches : false);

/** True when the user asked the OS for reduced motion (live). */
export function usePrefersReducedMotion(): boolean {
  return useSyncExternalStore(subscribe, snapshot, () => false);
}

/**
 * Animated count from 0 to `target` (ease-out, `duration` ms). Returns the
 * target immediately under reduced motion or when target is null.
 */
export function useCountUp(target: number | null, duration = 900): number | null {
  const reduced = usePrefersReducedMotion();
  const [frame, setFrame] = useState<{ target: number | null; value: number }>({ target: null, value: 0 });

  useEffect(() => {
    if (reduced || target === null) return;
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - start) / duration);
      setFrame({ target, value: countUpValue(target, p) });
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, duration, reduced]);

  if (target === null) return null;
  if (reduced) return target;
  return frame.target === target ? frame.value : 0;
}
