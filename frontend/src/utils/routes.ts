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
 */
import type { PageKey } from "../types";

export interface Route {
  page: PageKey;
  /** Resource identifier (UUID in this backend). Absent on list pages. */
  id?: string;
  /** Optional sub-view of a detail page, e.g. "assets" under a project. */
  section?: string;
}

export const DEFAULT_PAGE: PageKey = "home";
export const PUBLIC_PAGES: ReadonlySet<string> = new Set(["home", "login"]);
const SAFE_SEGMENT = /^[A-Za-z0-9._~-]{1,100}$/;

export function parseHash(hash: string, isPage: (value: string) => boolean): Route {
  const trimmed = hash.replace(/^#/, "").replace(/^\/+/, "").replace(/\/+$/, "");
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
  if (id !== undefined) {
    if (!SAFE_SEGMENT.test(id)) return { page: route.page };
    route.id = id;
    if (section !== undefined && SAFE_SEGMENT.test(section)) route.section = section;
  }
  return route;
}

export function buildHash(route: Route): string {
  if (route.page === DEFAULT_PAGE && !route.id) return "#/";
  const parts: string[] = [route.page];
  if (route.id) {
    parts.push(encodeURIComponent(route.id));
    if (route.section) parts.push(encodeURIComponent(route.section));
  }
  return `#/${parts.join("/")}`;
}

export const sameRoute = (a: Route, b: Route): boolean =>
  a.page === b.page && (a.id ?? null) === (b.id ?? null) && (a.section ?? null) === (b.section ?? null);
