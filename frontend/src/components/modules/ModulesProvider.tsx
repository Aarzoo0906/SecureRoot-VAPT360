/**
 * Discovers the optional feature modules enabled on the backend (see
 * hooks/useModules.ts for the contract).
 *
 * The request (GET /api/v1/modules) is sent only while signed in AND only if
 * some navigation item belongs to a module. Until a module ships a page,
 * nothing is requested at all, so the application behaves exactly as before.
 * Any failure leaves the module list empty (module items hidden).
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useAuth } from "../../hooks/useAuth";
import { ModulesContext, type ModulesContextValue } from "../../hooks/useModules";
import { listEnabledModules } from "../../services/modules";
import { enabledModuleKeys, modulesInNavigation, type ModuleInfo } from "../../utils/modules";
import { navigationGroups } from "../navigation/navigation";

const DISCOVERY_NEEDED = modulesInNavigation(navigationGroups).length > 0;

export function ModulesProvider({ children }: { children: ReactNode }) {
  const { status, user } = useAuth();
  const signedIn = status === "signed-in";
  const userId = user?.id ?? null;
  const [loaded, setLoaded] = useState<{ userId: string; modules: ModuleInfo[] } | null>(null);

  useEffect(() => {
    if (!DISCOVERY_NEEDED || !signedIn || !userId) return;
    const controller = new AbortController();
    listEnabledModules(controller.signal)
      .then((modules) => setLoaded({ userId, modules }))
      .catch(() => { if (!controller.signal.aborted) setLoaded({ userId, modules: [] }); });
    return () => controller.abort();
  }, [signedIn, userId]);

  // Only the signed-in user's own answer counts (never a previous session's).
  const modules = signedIn && loaded && loaded.userId === userId ? loaded.modules : null;
  const discoveryStatus: ModulesContextValue["status"] =
    !DISCOVERY_NEEDED ? "ready" : !signedIn || !userId ? "idle" : modules ? "ready" : "loading";
  const value = useMemo<ModulesContextValue>(() => {
    const list = modules ?? [];
    return { modules: list, enabled: enabledModuleKeys(list), status: discoveryStatus };
  }, [modules, discoveryStatus]);

  return <ModulesContext.Provider value={value}>{children}</ModulesContext.Provider>;
}
