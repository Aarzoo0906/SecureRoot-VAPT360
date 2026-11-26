/**
 * Recognises a failed dynamic import (code-split chunk), as opposed to an
 * error thrown while rendering (2026-11-26). Browsers word it differently:
 *   Chrome/Edge: "Failed to fetch dynamically imported module: <url>"
 *   Firefox:     "error loading dynamically imported module"
 *   Safari:      "Importing a module script failed."
 * Vite's dev server may also answer an outdated pre-bundle with
 * "504 Outdated Optimize Dep". Pure, so it runs under `node --test`.
 */
const PATTERNS = [
  /failed to fetch dynamically imported module/i,
  /error loading dynamically imported module/i,
  /importing a module script failed/i,
  /outdated optimize dep/i,
  /loading chunk [\w-]+ failed/i,
];

export function isChunkLoadError(error: unknown): boolean {
  const message = error instanceof Error ? `${error.name} ${error.message}` : typeof error === "string" ? error : "";
  return PATTERNS.some((p) => p.test(message));
}
