/**
 * Discovers the optional feature modules enabled on the backend (see
 * hooks/useModules.ts for the contract).
 *
 * The request (GET /api/v1/modules) is sent only while signed in AND only if
 * some navigation item belongs to a module. Until a module ships a page,
 * nothing is requested at all, so the application behaves exactly as before.
 * Any failure leaves the module list empty (module items hidden) and reports
 * status "error" with the reason, so module pages can say the check failed
 * instead of claiming the module is disabled (2026-12-10); `retry` asks again.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useAuth } from "../../hooks/useAuth";
import { ModulesContext, type ModulesContextValue } from "../../hooks/useModules";
import { ApiError } from "../../services/api";
import { listEnabledModules } from "../../services/modules";
import { enabledModuleKeys, modulesInNavigation, type ModuleInfo } from "../../utils/modules";
import { navigationGroups } from "../navigation/navigation";

const DISCOVERY_NEEDED = modulesInNavigation(navigationGroups).length > 0;

export function ModulesProvider({ children }: { children: ReactNode }) {
  const { status, user } = useAuth();
  const signedIn = status === "signed-in";
  const userId = user?.id ?? null;
  const [loaded, setLoaded] = useState<{ userId: string; attempt: number; modules: ModuleInfo[]; error?: string } | null>(null);
  const [attempt, setAttempt] = useState(0);
  const retry = useCallback(() => setAttempt((n) => n + 1), []);

  useEffect(() => {
    if (!DISCOVERY_NEEDED || !signedIn || !userId) return;
    const controller = new AbortController();
    listEnabledModules(controller.signal)
      .then((modules) => setLoaded({ userId, attempt, modules }))
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        const reason = error instanceof ApiError ? error.message : "Unable to reach the backend API";
        setLoaded({ userId, attempt, modules: [], error: reason });
      });
    return () => controller.abort();
  }, [signedIn, userId, attempt]);

  // Only the signed-in user's own answer to the latest attempt counts (never a previous session's).
  const current = signedIn && loaded && loaded.userId === userId && loaded.attempt === attempt ? loaded : null;
  const modules = current ? current.modules : null;
  const error = current?.error;
  const discoveryStatus: ModulesContextValue["status"] =
    !DISCOVERY_NEEDED ? "ready" : !signedIn || !userId ? "idle" : !current ? "loading" : error ? "error" : "ready";
  const value = useMemo<ModulesContextValue>(() => {
    const list = modules ?? [];
    return { modules: list, enabled: enabledModuleKeys(list), status: discoveryStatus, error, retry };
  }, [modules, discoveryStatus, error, retry]);

  return <ModulesContext.Provider value={value}>{children}</ModulesContext.Provider>;
}
