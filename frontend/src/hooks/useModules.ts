import { createContext, useContext } from "react";
import { NO_MODULES, type EnabledModules, type ModuleInfo } from "../utils/modules";

/**
 * Optional feature modules reported by the backend (components/modules/ModulesProvider.tsx).
 *
 * - `enabled` is empty until discovery has answered, when discovery is not
 *   needed (no navigation item belongs to a module), when signed out, and
 *   when discovery fails: module items stay hidden rather than guessed.
 * - `status` lets a module page wait for the answer instead of flashing a
 *   "not enabled" message: "loading" while the request is in flight, "ready"
 *   once answered (or when nothing needs to be asked), "idle" when signed out,
 *   "error" when the discovery request failed (not the documented 404, which
 *   means "no optional modules" and is "ready"); `error` then holds the reason
 *   and `retry` asks again (2026-12-10).
 * - Outside a provider the hook returns "no modules", ready.
 */
export type ModulesStatus = "idle" | "loading" | "ready" | "error";

export interface ModulesContextValue {
  modules: readonly ModuleInfo[];
  enabled: EnabledModules;
  status: ModulesStatus;
  /** Why discovery failed (status "error" only). */
  error?: string;
  /** Ask the backend again (no-op outside a provider). */
  retry?: () => void;
}

const NONE: ModulesContextValue = { modules: [], enabled: NO_MODULES, status: "ready" };

export const ModulesContext = createContext<ModulesContextValue>(NONE);

export const useModules = (): ModulesContextValue => useContext(ModulesContext);
