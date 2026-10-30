import { useCallback, useEffect, useState } from "react";
import type { PageKey } from "../types";
import { findNavItem } from "../components/navigation/navigation";

const DEFAULT_PAGE: PageKey = "dashboard";

const readPageFromHash = (): PageKey => {
  const hash = window.location.hash.replace(/^#\/?/, "");
  return findNavItem(hash as PageKey) ? (hash as PageKey) : DEFAULT_PAGE;
};

/**
 * Minimal hash-based page state for Day 2.
 *
 * Deliberately small: when React Router is introduced (Day 5, with the
 * project screens) only this hook and the sidebar links need to change.
 */
export function useNavigation() {
  const [currentPage, setCurrentPage] = useState<PageKey>(readPageFromHash);

  useEffect(() => {
    const onHashChange = () => setCurrentPage(readPageFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigate = useCallback((page: PageKey) => {
    window.location.hash = `/${page}`;
  }, []);

  return { currentPage, navigate };
}
