/**
 * Hash routes: `#/<page>[/<id>[/<section>]]`.
 *
 * Pure functions, kept apart from React so they can be unit-tested with the
 * Node test runner. `useNavigation` is the only consumer.
 *
 *   #/dashboard                → { page: "dashboard" }
 *   #/clients                  → { page: "clients" }
 *   #/clients/3f2…             → { page: "clients", id: "3f2…" }
 *   #/projects/9a1…/assets     → { page: "projects", id: "9a1…", section: "assets" }
 *   #/vulnerabilities/7c0…     → { page: "vulnerabilities", id: "7c0…" }
 *
 * Only known page keys are routable; an empty or unknown hash falls back to
 * the public landing page (`home`). Segments are URI-decoded and ids are
 * limited to a conservative character set, so a hash can never carry
 * markup or path tricks into the app.
 *
 * One-time links (2026-11-23): the reset-password and accept-invitation
 * pages read `?token=` from the hash query:
 *
 *   #/reset-password?token=AbC…     → { page: "reset-password", token: "AbC…" }
 *   #/accept-invitation?token=AbC…  → { page: "accept-invitation", token: "AbC…" }
 *
 * The token is kept only for those pages and only when it looks like a
 * server-issued URL-safe token; other queries are ignored (see QUERY_PAGES). Pages copy it
 * into memory and replace the hash without it straight away.
 *
 * Filter queries (2026-11-23): list pages in QUERY_PAGES keep their raw
 * query string so filters can be deep-linked and survive selection changes:
 *
 *   #/vulnerabilities?severity=high&cwe_id=CWE-79      → { page, query: "severity=high&cwe_id=CWE-79" }
 *   #/vulnerabilities/7c0…?status=open                 → { page, id: "7c0…", query: "status=open" }
 *
 * The router does not interpret it; the page validates every key it reads
 * (utils/findingFilters.ts) and ignores the rest. Over-long queries are dropped.
 */
import type { PageKey } from "../types";

export interface Route {
  page: PageKey;
  /** Resource identifier (UUID in this backend). Absent on list pages. */
  id?: string;
  /** Optional sub-view of a detail page, e.g. "assets" under a project. */
  section?: string;
  /** One-time token from `?token=` (TOKEN_PAGES only). Never logged. */
  token?: string;
  /** Raw filter query without the `?` (QUERY_PAGES only); validated by the page. */
  query?: string;
}

export const DEFAULT_PAGE: PageKey = "home";
export const PUBLIC_PAGES: ReadonlySet<string> = new Set([
  "home", "login", "register", "forgot-password", "reset-password", "accept-invitation",
]);
/** Public pages that accept a one-time `?token=` in the hash query. */
export const TOKEN_PAGES: ReadonlySet<string> = new Set(["reset-password", "accept-invitation"]);
/** List pages whose filters live in the hash query. */
// sbom-inventory (checkpoint 5C.3): filters validated by utils/sbomInventory.ts.
// sbom-vex (Phase 2B): tab and filters validated by utils/sbomVex.ts.
export const QUERY_PAGES: ReadonlySet<string> = new Set(["vulnerabilities", "sbom-inventory", "sbom-vulnerabilities", "sbom-vex"]);
export const MAX_QUERY_LENGTH = 1000;
const SAFE_SEGMENT = /^[A-Za-z0-9._~-]{1,100}$/;
/** Mirrors the backend's TokenBody (20-200 chars); URL-safe alphabet only. */
const SAFE_TOKEN = /^[A-Za-z0-9._~-]{20,200}$/;

/** `?token=` from a hash like `#/reset-password?token=…`; null when absent or malformed. */
export function tokenFromHash(hash: string): string | null {
  const q = hash.indexOf("?");
  if (q < 0) return null;
  let value: string | null;
  try {
    value = new URLSearchParams(hash.slice(q + 1)).get("token");
  } catch {
    return null;
  }
  return value && SAFE_TOKEN.test(value) ? value : null;
}

export function parseHash(hash: string, isPage: (value: string) => boolean): Route {
  const q = hash.indexOf("?");
  const pathPart = q >= 0 ? hash.slice(0, q) : hash;
  const trimmed = pathPart.replace(/^#/, "").replace(/^\/+/, "").replace(/\/+$/, "");
  if (!trimmed) return { page: DEFAULT_PAGE };
  const segments = trimmed.split("/").map((segment) => {
    try {
      return decodeURIComponent(segment);
    } catch {
      return "";
    }
  });
  const [page, id, section] = segments;
  if (!page || !isPage(page)) return { page: DEFAULT_PAGE };
  const route: Route = { page: page as PageKey };
  if (TOKEN_PAGES.has(page)) {
    const token = tokenFromHash(hash);
    if (token) route.token = token;
    return route; // token pages take no id/section
  }
  if (QUERY_PAGES.has(page) && q >= 0) {
    const query = hash.slice(q + 1);
    if (query && query.length <= MAX_QUERY_LENGTH) route.query = query;
  }
  if (id !== undefined) {
    if (!SAFE_SEGMENT.test(id)) return route.query ? { page: route.page, query: route.query } : { page: route.page };
    route.id = id;
    if (section !== undefined && SAFE_SEGMENT.test(section)) route.section = section;
  }
  return route;
}

export function buildHash(route: Route): string {
  if (route.page === DEFAULT_PAGE && !route.id) return "#/";
  if (TOKEN_PAGES.has(route.page)) {
    return route.token && SAFE_TOKEN.test(route.token)
      ? `#/${route.page}?token=${encodeURIComponent(route.token)}`
      : `#/${route.page}`;
  }
  const parts: string[] = [route.page];
  if (route.id) {
    parts.push(encodeURIComponent(route.id));
    if (route.section) parts.push(encodeURIComponent(route.section));
  }
  const query = QUERY_PAGES.has(route.page) && route.query && route.query.length <= MAX_QUERY_LENGTH ? `?${route.query}` : "";
  return `#/${parts.join("/")}${query}`;
}

export const sameRoute = (a: Route, b: Route): boolean =>
  a.page === b.page && (a.id ?? null) === (b.id ?? null) && (a.section ?? null) === (b.section ?? null)
  && (a.token ?? null) === (b.token ?? null) && (a.query ?? null) === (b.query ?? null);
