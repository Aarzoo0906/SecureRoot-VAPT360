/**
 * Global search (final sprint Day 1): clients, projects, assets and findings
 * the caller may open; scoped and role-gated by the server. Debounced, one
 * request in flight, results open the record's page.
 *
 * Accessibility: WAI-ARIA combobox (input) + listbox popup with grouped
 * options. Arrow keys move the active option (aria-activedescendant), Home /
 * End jump, Enter opens it, Escape closes the list (a second Escape clears
 * the text or closes the phone overlay). Below `md` the box collapses to an
 * icon button that opens a full-width search bar. Key handling lives in
 * utils/searchNav.ts (unit-tested).
 */
import { ArrowLeft, Loader2, Search } from "lucide-react";
import { useEffect, useId, useReducer, useRef, useState, type KeyboardEvent } from "react";
import { useNavigation } from "../../hooks/useNavigation";
import { ApiError } from "../../services/api";
import { searchPlatform, type SearchHit } from "../../services/search";
import { INITIAL_SEARCH_NAV, handledKey, optionId, searchNavEffect, searchNavReducer } from "../../utils/searchNav";
import { SEARCH_DEBOUNCE_MS, groupHits, searchHitRoute, shouldSearch } from "../../utils/topbar";

interface Result { query: string; hits: SearchHit[] | null; error: string | null }

export function GlobalSearch() {
  const { navigateTo } = useNavigation();
  const [q, setQ] = useState("");
  const [nav, dispatch] = useReducer(searchNavReducer, INITIAL_SEARCH_NAV);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const listId = useId();
  const query = q.trim();

  useEffect(() => {
    if (!shouldSearch(query)) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      searchPlatform(query, controller.signal)
        .then((r) => setResult({ query, hits: r.results, error: null }))
        .catch((err) => {
          if (!controller.signal.aborted) setResult({ query, hits: null, error: err instanceof ApiError ? err.message : "Search failed" });
        });
    }, SEARCH_DEBOUNCE_MS);
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [query]);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) {
        dispatch({ type: "close" });
        setMobileOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, []);

  useEffect(() => {
    if (mobileOpen) input.current?.focus();
  }, [mobileOpen]);

  // Only show results that belong to what is typed now (no stale flashes).
  const current = result && result.query === query ? result : null;
  const busy = shouldSearch(query) && !current;
  const grouped = current?.hits ? groupHits(current.hits) : [];
  // Each group knows the flat index of its first option (for aria-activedescendant).
  const groups = grouped.map((g, gi) => ({ ...g, start: grouped.slice(0, gi).reduce((n, x) => n + x.hits.length, 0) }));
  const flat = grouped.flatMap((g) => g.hits);
  const listOpen = nav.open && shouldSearch(query);
  const active = listOpen && nav.active >= 0 && nav.active < flat.length ? nav.active : -1;

  useEffect(() => {
    if (active >= 0) document.getElementById(optionId(listId, active))?.scrollIntoView({ block: "nearest" });
  }, [active, listId]);

  const closeMobile = () => {
    setMobileOpen(false);
    trigger.current?.focus();
  };
  const go = (hit: SearchHit) => {
    navigateTo(searchHitRoute(hit));
    dispatch({ type: "close" });
    setQ("");
    setMobileOpen(false);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    const effect = searchNavEffect({ open: listOpen, active }, e.key, flat.length);
    if (handledKey(e.key, listOpen)) e.preventDefault();
    if (effect === "choose") return go(flat[active]);
    if (e.key === "Escape") {
      e.preventDefault();
      if (!listOpen) {
        if (mobileOpen) return closeMobile();
        if (effect === "clear") setQ("");
        return;
      }
    }
    dispatch({ type: "key", key: e.key, count: flat.length });
  };

  return (
    <>
      <button ref={trigger} type="button" onClick={() => setMobileOpen(true)} aria-label="Search the platform"
              aria-expanded={mobileOpen}
              className={`rounded-lg p-2 text-text-muted hover:bg-surface-raised hover:text-text-main md:hidden ${mobileOpen ? "invisible" : ""}`}>
        <Search className="h-5 w-5" aria-hidden="true" />
      </button>
      <div ref={box}
           className={mobileOpen
             ? "fixed inset-x-0 top-0 z-40 flex items-center gap-2 border-b border-border bg-surface-base px-3 py-3 shadow-card md:static md:block md:w-72 md:border-0 md:p-0 md:shadow-none"
             : "relative hidden md:block md:w-72"}>
        {mobileOpen && (
          <button type="button" onClick={closeMobile} aria-label="Close search"
                  className="rounded-lg p-2 text-text-muted hover:bg-surface-raised hover:text-text-main md:hidden">
            <ArrowLeft className="h-5 w-5" aria-hidden="true" />
          </button>
        )}
        <div className="relative min-w-0 flex-1">
          <label className="flex items-center gap-2 rounded-lg border border-border bg-surface-card px-3 py-1.5 text-xs text-text-dim focus-within:border-primary">
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Search className="h-4 w-4" aria-hidden="true" />}
            <span className="sr-only">Search the platform</span>
            <input ref={input} type="text" inputMode="search" value={q} placeholder="Search clients, projects, assets, findings"
                   role="combobox" aria-expanded={listOpen} aria-controls={listId} aria-autocomplete="list"
                   aria-activedescendant={active >= 0 ? optionId(listId, active) : undefined}
                   onChange={(e) => { setQ(e.target.value); dispatch({ type: "input" }); }}
                   onFocus={() => dispatch({ type: "focus" })}
                   onKeyDown={onKeyDown}
                   maxLength={100} autoComplete="off" spellCheck={false}
                   className="w-full bg-transparent text-sm text-text-main placeholder:text-text-dim focus:outline-none" />
          </label>
          <div id={listId} role="listbox" aria-label="Search results" hidden={!listOpen}
               className="popover-enter absolute left-0 right-0 z-30 mt-1 max-h-[min(24rem,70vh)] overflow-y-auto rounded-lg border border-border bg-surface-card p-2 shadow-card md:left-auto md:w-[26rem] md:max-w-[calc(100vw-2rem)]">
            {listOpen && (
              <>
                {current?.error && <p role="alert" className="px-2 py-1.5 text-xs text-critical-fg">{current.error}</p>}
                {current?.hits && groups.length === 0 && <p role="status" className="px-2 py-1.5 text-xs text-text-dim">No matches you have access to.</p>}
                {busy && <p role="status" className="px-2 py-1.5 text-xs text-text-dim">Searching…</p>}
                {groups.map((g) => (
                  <div key={g.kind} role="group" aria-labelledby={`${listId}-${g.kind}`} className="mb-1">
                    <p id={`${listId}-${g.kind}`} role="presentation" className="px-2 pb-0.5 pt-1 text-[10px] font-semibold uppercase tracking-wide text-text-dim">{g.label}</p>
                    {g.hits.map((h, hi) => {
                      const i = g.start + hi;
                      const selected = i === active;
                      return (
                        <div key={`${h.kind}:${h.id}`} id={optionId(listId, i)} role="option" aria-selected={selected}
                             onMouseDown={(e) => e.preventDefault()} onClick={() => go(h)}
                             onMouseMove={() => { if (!selected) dispatch({ type: "hover", index: i }); }}
                             className={`block w-full cursor-pointer rounded-md px-2 py-1.5 text-left ${selected ? "bg-surface-raised ring-1 ring-inset ring-primary/50" : "hover:bg-surface-raised"}`}>
                          <span className="block truncate text-xs text-text-main">{h.title}</span>
                          {h.subtitle && <span className="block truncate text-[11px] text-text-dim">{h.subtitle}</span>}
                        </div>
                      );
                    })}
                  </div>
                ))}
              </>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
