/**
 * Keyboard model for the global search combobox (WAI-ARIA combobox with a
 * listbox popup). Pure, so the key handling is unit-tested without a DOM.
 *
 * - ArrowDown / ArrowUp move the active option and wrap; they open the list.
 * - Home / End jump to the first / last option while the list is open.
 * - Enter chooses the active option (if any).
 * - Escape closes the list first; a second Escape clears the text.
 */
export interface SearchNavState {
  open: boolean;
  /** Index into the flat option list, or -1 for none. */
  active: number;
}

export type SearchNavAction =
  | { type: "key"; key: string; count: number }
  | { type: "input" }
  | { type: "focus" }
  | { type: "close" }
  | { type: "hover"; index: number }
  | { type: "results"; count: number };

export type SearchNavEffect = "none" | "choose" | "clear";

export const INITIAL_SEARCH_NAV: SearchNavState = { open: false, active: -1 };

export function searchNavReducer(state: SearchNavState, action: SearchNavAction): SearchNavState {
  switch (action.type) {
    case "input":
    case "focus":
      return { open: true, active: -1 };
    case "close":
      return { open: false, active: -1 };
    case "hover":
      return { ...state, active: action.index };
    case "results":
      return state.active >= action.count ? { ...state, active: action.count - 1 } : state;
    case "key": {
      const { key, count } = action;
      if (key === "ArrowDown") {
        if (!state.open || count === 0) return { open: true, active: count ? 0 : -1 };
        return { open: true, active: (state.active + 1) % count };
      }
      if (key === "ArrowUp") {
        if (!state.open || count === 0) return { open: true, active: count ? count - 1 : -1 };
        return { open: true, active: state.active <= 0 ? count - 1 : state.active - 1 };
      }
      if (key === "Home" && state.open && count) return { ...state, active: 0 };
      if (key === "End" && state.open && count) return { ...state, active: count - 1 };
      if (key === "Escape" || key === "Tab") return { open: false, active: -1 };
      return state;
    }
  }
}

/** What the component should do besides updating state for a key press. */
export function searchNavEffect(state: SearchNavState, key: string, count: number): SearchNavEffect {
  if (key === "Enter" && state.open && state.active >= 0 && state.active < count) return "choose";
  if (key === "Escape" && !state.open) return "clear";
  return "none";
}

/** Keys the component should `preventDefault()` (caret moves / form submits). */
export const handledKey = (key: string, open: boolean): boolean =>
  key === "ArrowDown" || key === "ArrowUp" || (open && (key === "Home" || key === "End" || key === "Enter"));

export const optionId = (base: string, index: number) => `${base}-opt-${index}`;
