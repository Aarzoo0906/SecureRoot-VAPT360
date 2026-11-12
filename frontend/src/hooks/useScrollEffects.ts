/**
 * Small, dependency-free motion helpers for the public landing page.
 * Every effect checks `prefers-reduced-motion` and does nothing when set
 * (the CSS in index.css also neutralises the classes, belt and braces).
 */
import { useCallback, useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";

export const prefersReducedMotion = (): boolean =>
  typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true;

/**
 * Adds `is-visible` to every `.reveal` element inside `root` the first time it
 * scrolls into view. One observer for the whole page, not one per card.
 */
export function useRevealOnScroll<T extends HTMLElement>() {
  const root = useRef<T>(null);
  useEffect(() => {
    const container = root.current;
    if (!container) return;
    const targets = Array.from(container.querySelectorAll<HTMLElement>(".reveal"));
    if (prefersReducedMotion() || typeof IntersectionObserver === "undefined") {
      targets.forEach((el) => el.classList.add("is-visible"));
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        }
      },
      { rootMargin: "0px 0px -10% 0px", threshold: 0.1 },
    );
    targets.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, []);
  return root;
}

/** Id of the section currently occupying the viewport centre, for nav highlighting. */
export function useActiveSection(ids: readonly string[]): string {
  const [active, setActive] = useState(ids[0] ?? "");
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const sections = ids.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => el !== null);
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
        if (visible) setActive(visible.target.id);
      },
      { rootMargin: "-40% 0px -50% 0px", threshold: [0, 0.2, 0.5, 1] },
    );
    sections.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, [ids]);
  return active;
}

/** True once the page has scrolled past `offset` pixels (sticky nav styling). */
export function useScrolled(offset = 24): boolean {
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > offset);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, [offset]);
  return scrolled;
}

/**
 * Pointer tilt: writes --tx/--ty custom properties the `.tilt` class reads.
 * Pure CSS transform, no re-render per move. Max tilt in degrees.
 */
export function useTilt(max = 6) {
  const onPointerMove = useCallback((event: ReactPointerEvent<HTMLElement>) => {
    if (prefersReducedMotion() || event.pointerType === "touch") return;
    const el = event.currentTarget;
    const rect = el.getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width - 0.5;
    const y = (event.clientY - rect.top) / rect.height - 0.5;
    el.style.setProperty("--tx", `${(x * max * 2).toFixed(2)}deg`);
    el.style.setProperty("--ty", `${(-y * max * 2).toFixed(2)}deg`);
  }, [max]);
  const onPointerLeave = useCallback((event: ReactPointerEvent<HTMLElement>) => {
    event.currentTarget.style.setProperty("--tx", "0deg");
    event.currentTarget.style.setProperty("--ty", "0deg");
  }, []);
  return { onPointerMove, onPointerLeave, className: "tilt" };
}
