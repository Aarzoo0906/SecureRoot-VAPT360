import { useCallback, useEffect, useState } from "react";
import type { PageKey } from "../types";
import { findNavItem } from "../components/navigation/navigation";
import { buildHash, PUBLIC_PAGES, parseHash, sameRoute, type Route } from "../utils/routes";

const isPage = (value: string) => PUBLIC_PAGES.has(value) || findNavItem(value as PageKey) !== undefined;
const readRoute = (): Route => parseHash(window.location.hash, isPage);

/**
 * Hash-based navigation: `#/<page>[/<id>[/<section>]]`.
 *
 * Day 2 introduced `#/<page>`; Day 15 added resource ids and sections on top
 * (`#/clients/<id>`, `#/projects/<id>/assets`) without a router dependency:
 * the browser's history and back button already work with hashes, and the
 * parser in utils/routes.ts is unit-tested. `currentPage` keeps its old
 * meaning so existing callers are unaffected.
 *
 *   const { route, currentPage, navigate, navigateTo, hrefFor } = useNavigation();
 *   navigate("clients");                         // list
 *   navigateTo({ page: "clients", id });          // detail
 *   <a href={hrefFor({ page: "projects", id })}>  // real link (middle-click works)
 */
export function useNavigation() {
  const [route, setRoute] = useState<Route>(readRoute);

  useEffect(() => {
    const onHashChange = () => {
      const next = readRoute();
      setRoute((current) => (sameRoute(current, next) ? current : next));
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigateTo = useCallback((target: Route, { replace = false } = {}) => {
    const hash = buildHash(target);
    if (replace) window.history.replaceState(null, "", hash);
    else window.location.hash = hash;
    // replaceState does not fire hashchange; keep state in step either way.
    setRoute((current) => (sameRoute(current, target) ? current : target));
  }, []);

  const navigate = useCallback((page: PageKey) => navigateTo({ page }), [navigateTo]);

  return { route, currentPage: route.page, navigate, navigateTo, hrefFor: buildHash };
}
